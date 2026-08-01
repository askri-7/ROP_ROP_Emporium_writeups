# ret2csu Deep Dive: Complete Writeup

## Table of Contents
1. [What is `__libc_csu_init`?](#what-is-__libc_csu_init)
2. [`.init_array` vs `.fini_array`](#init_array-vs-fini_array)
3. [Why Gadget Finders Miss CSU Gadgets](#why-gadget-finders-miss-csu-gadgets)
4. [The ret2csu Technique](#the-ret2csu-technique)
5. [The 32-bit RDI Limitation](#the-32-bit-rdi-limitation)
6. [The `.fini_array` Trampoline](#the-fini_array-trampoline)
7. [Why You Can't Put `pop rdi` in `r12`](#what-you-can-put-in-pop-rdi-in-r12)
8. [Line-by-Line Exploit Breakdown](#line-by-line-exploit-breakdown)
9. [Common Bugs & Fixes](#common-bugs--fixes)

---

## What is `__libc_csu_init`?

**CSU** stands for **C StartUp**.

`__libc_csu_init` is a function that exists in **every dynamically linked ELF binary compiled with glibc**. It is part of the program bootstrap sequence:

```
_start → __libc_start_main → __libc_csu_init → main()
```

### What does it do?

It walks through the `.init_array` section and calls every function pointer stored there. These are:
- Global C++ constructors
- Functions marked with `__attribute__((constructor))`
- Other initialization routines

### Why does it matter for ROP?

To call those constructors with arguments, `__libc_csu_init` needs to:
1. Load function pointers from memory
2. Set up argument registers (`rdi`, `rsi`, `rdx`)
3. Call the function
4. Loop until done

That loop logic contains the exact sequence we abuse:

```asm
mov rdx, r15
mov rsi, r14
mov edi, r13d
call qword ptr [r12 + rbx*8]
```

This gives us control over **RSI**, **RDX**, and partial control over **RDI** — all from a function that is guaranteed to exist in every glibc binary.

---

## `.init_array` vs `.fini_array`

These are special ELF sections that contain **arrays of function pointers**.

### `.init_array`

| Property | Value |
|----------|-------|
| When executed | **Before** `main()` |
| Purpose | Run constructors / initialization code |
| Called by | `__libc_csu_init` |
| Direction | Forward (0 → n) |

### `.fini_array`

| Property | Value |
|----------|-------|
| When executed | **After** `main()` returns or `exit()` is called |
| Purpose | Run destructors / cleanup code |
| Called by | `__libc_csu_fini` |
| Direction | Backward (n → 0) |

### What do they actually contain?

They contain **raw 8-byte pointers** (little-endian). For example, at `0x600df8`:

```
Bytes:     d0 05 40 00 00 00 00 00
Pointer:   0x00000000004005d0   ← address of __do_global_dtors_aux
```
![ __do_global_dtors_aux](assets/01.png)

When `objdump -d` shows:
```
600df8:  d0 05 40 00 00 00   rol BYTE PTR [rip+0x40], 1
```
![ fini_array](assets/02.png)

This is **data being misinterpreted as code**. The `.fini_array` is not executable — it stores pointers. The CPU never executes these bytes directly; the loader reads the pointer and jumps to it.

---

## Why Gadget Finders Miss CSU Gadgets

Tools like `ROPgadget`, `ropper`, and `radare2` search **backwards from `ret` instructions**. The CSU caller gadget fails their checks for multiple reasons:

### 1. Backward Search from `ret`

Gadget finders scan for `0xc3` (`ret`), then walk backwards. The useful `mov` instructions in CSU are **far** from the `ret`:

```asm
mov rdx, r15          ← useful gadget starts here
mov rsi, r14
mov edi, r13d
call [r12 + rbx*8]    ← NOT a ret
add rbx, 1
cmp rbp, rbx
jne back              ← conditional jump
add rsp, 8
pop rbx
pop rbp
pop r12
pop r13
pop r14
pop r15
ret                   ← ret is here, ~15 bytes away
```

Default search depth (5-10 instructions) never reaches the `ret`.

### 2. `call` is a "Poison" Instruction

Gadget finders treat `call` as invalid because it:
- Pushes a return address onto the stack (corrupts ROP chain assumptions)
- Changes control flow unpredictably

Most tools discard any sequence containing `call`.

### 3. Conditional Jumps Break Tracing

The `jne` loop means backward tracing from `ret` hits a branch. Tools can't know which path to follow, so they discard the sequence.

### 4. The `pop` Gadget IS Found

The `pop rbx; pop rbp; ...; pop r15; ret` at the end **is** found because it's a clean sequence ending in `ret`. But the **caller part** (`mov rdx, r15` etc.) remains hidden.

### Bottom Line

> **You don't find ret2csu with gadget finders. You know it exists in every glibc binary, so you look for it manually in `__libc_csu_init`.**

---

## The ret2csu Technique

### The Two Gadgets

#### Gadget 1: The Popper (`csu_pop`)
```asm
pop rbx
pop rbp
pop r12
pop r13
pop r14
pop r15
ret
```

Sets up 6 registers from the stack.

#### Gadget 2: The Caller (`csu_mov`)
```asm
mov rdx, r15           ; RDX = r15
mov rsi, r14           ; RSI = r14
mov edi, r13d          ; EDI = lower 32 bits of r13 (zero-extended to RDI)
call qword ptr [r12 + rbx*8]   ; indirect call
```
![ libc_csu_init](assets/03.png)
![ ](assets/04.png)

### Why `rbx = 0` and `rbp = 1`?

After the `call`:
```asm
add rbx, 1             ; rbx becomes 1
cmp rbp, rbx           ; compare rbp with 1
jne 0x400680           ; if not equal, loop back!
```

- `rbx = 0` → `[r12 + 0]` calls the function at the address pointed to by `r12`
- `rbp = 1` → after `add rbx, 1`, we have `rbx = 1`, so `cmp 1, 1` passes and we **fall through** instead of looping

### The Indirect Call

```asm
call qword ptr [r12 + rbx*8]
```

**`r12` must point to a memory location that contains a function pointer.**

It is **NOT** `call r12`. The CPU:
1. Reads 8 bytes from address `r12`
2. Uses that value as the target address
3. Calls it

So `r12` needs a **pointer to a pointer** (one level of indirection).

---

## The 32-bit RDI Limitation

The instruction is:

```asm
mov edi, r13d
```

Not `mov rdi, r13`. This is a **32-bit move with zero-extension**:

```
Before: r13 = 0xDEADBEEFDEADBEEF
After:  rdi = 0x00000000DEADBEEF   ← upper 32 bits CLEARED
```

If the target function checks the **full 64-bit RDI**, CSU cannot set it. You need a separate `pop rdi; ret` gadget after the CSU sequence.

---

## The `.fini_array` Trampoline

### Why use `.fini_array`?

The CSU `call` instruction **must** call something. It pushes a return address and jumps. We need a function that:
- Takes no arguments (or ignores them)
- Returns cleanly
- Doesn't crash

`.fini_array` contains a pointer to `__do_global_dtors_aux`, which does exactly that.

### What does `__do_global_dtors_aux` do?

It runs destructors registered in `.fini_array` and `atexit()`. Roughly:

```c
void __do_global_dtors_aux() {
    while (fini_array[idx] != NULL) {
        fini_array[idx]();
        idx++;
    }
}
```

It **does not** reinitialize the program. It just loops through function pointers and returns. Perfect disposable trampoline.

### Why not `__libc_csu_fini`?

`__libc_csu_fini` is the counterpart to `__libc_csu_init`. It runs destructors but typically **does not** have the multi-register `mov` setup. It just loops and calls function pointers without setting up `rdx/rsi/rdi`. It's not useful for ret2csu.

---

> **The CSU `call` is not a `ret`-based gadget. It pollutes the stack with its own return address. You cannot chain out of it directly — you must let it return to the CSU cleanup code first.**

---

## Exploit Breakdown

we need to call ret2win in libretcsu.so to get the flag decrypted 
 ![](assets/06.png)

fortunately we have a plt entry for ret2win 

![](assets/07.png)


```
[ 40 bytes "A" ]              ← overflow buffer + saved RBP
[ GAD2 ]                      ← pop rbx; pop rbp; pop r12; pop r13; pop r14; pop r15; ret
[ 0 ]                         ← rbx = 0  → no offset on [r12]
[ 1 ]                         ← rbp = 1  → cmp passes after add rbx,1
[ pointer ]                   ← r12 → .got / .bss / .fini_array
[ 0 ]                         ← r13 → dummy edi (only lower 32 bits)
[ arg2 ]                      ← r14 → rsi
[ arg3 ]                      ← r15 → rdx
[ GAD1 ]                      ← mov rdx,r15; mov rsi,r14; mov edi,r13d; call [r12]
[ 0 × 7 ]                     ← absorb: add rsp,8 + pop rbx/rbp/r12/r13/r14/r15
[ pop rdi; ret ]              ← set full 64-bit RDI
[ arg1 ]                      ← 0xdeadbeefdeadbeef
[ ret ]                       ← stack alignment
[ ret2win@plt ]               ← target function
```
## Key Takeaways

1. **CSU is universal** — `__libc_csu_init` exists in every glibc binary
2. **Gadget finders miss it** — backward search from `ret`, `call` poisoning, and conditional jumps hide it
3. **`.fini_array` contains pointers** — not code. `objdump -d` lies to you.
4. **`call [r12]` needs indirection** — `r12` points to memory containing a function address
5. **`edi` is 32-bit only** — use `pop rdi` for full 64-bit RDI
6. **`rbx=0, rbp=1` is mandatory** — otherwise you loop forever
7. **7 junk qwords after GAD1** — absorb the `add rsp,8` and 6 `pop`s

---
![flag](assets/05.png)

*Flag captured. 🚩*

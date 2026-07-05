# ROP Emporium — `split` (x86-64) Writeup



---

## Challenge Overview

Buffer overflow in `pwnme()` function. 
**Goal of this challenge:** the binary has no direct way to call
`system("/bin/cat flag.txt")`, but the string `"/bin/cat flag.txt"` and a
call to `system@plt` both exist *somewhere* in the binary. We need to build
a ROP chain that loads the string's address into `rdi` (first argument
register on x86-64 System V ABI) and then jumps into `system@plt`.

---

## Step 1: Binary Analysis

![Binary Checksec](./assets/01_checksec.png)


---

## 1. Recon

First pass with `checksec` (via pwntools) to see what protections are in place:

```
Arch:       amd64-64-little
RELRO:      Partial RELRO
Stack:      No canary found
NX:         NX enabled
PIE:        No PIE (0x400000)
Stripped:   No
```

Key takeaways:
- **No canary** → a plain buffer overflow will work without needing to leak/guess a canary.
- **No PIE** → addresses are static, we can hardcode them directly (no need to leak a base address first).
- **NX enabled** → can't just jump to shellcode on the stack, so this has to be a ROP/`ret2libc`-style chain instead of shellcode injection.

---

## 2. Disassembling `main`


in `pwndbg`:

![main disassembly](assets/02-main-disassembly.png)

`main` sets up stdout buffering, prints a couple of banner strings, then
calls `pwnme()` — that's the function that actually reads our input.


---

## 3. Disassembling `pwnme` — finding the overflow

The relevant part:

```asm
lea    rax, [rbp-0x20]
mov    edx, 0x60        ; read() len = 0x60 (96) bytes
mov    rsi, rax          ; buf = rbp-0x20
mov    edi, 0x0
call   read@plt
```

The buffer starts at `rbp-0x20` (32 bytes below the saved base pointer), but
`read()` is told to read **0x60 (96) bytes** into it. That's way more than
the buffer can hold, so this is a classic stack buffer overflow.

**Offset math:**
```
buffer size        = 0x20 = 32 bytes
saved rbp           = 8 bytes
------------------------------------
total padding to reach return addr = 32 + 8 = 40 bytes
```

That's exactly the `40` in our payload's `b"A"*40` padding.

![pwnme disassembly](assets/03-pwnme-disassembly.png)

---

## 4. Finding a usable function in the PLT

Looking at the `.plt` section, `system@plt` is already present at `0x400560`
so we don't need to leak libc to get a `system()` call; we can
jump straight into the PLT stub !!!

```
0000000000400560 <system@plt>:
  400560:  jmp  QWORD PTR [rip+0x200aba]   # -> system@GLIBC_2.2.5
```

![PLT section listing](assets/04-plt-section.png)

---

## 5. Finding ROP gadgets

Using ROPgadget :

```
ROPgadget --binary split | grep -E '(rdi|rdx|ret|rsi)'
```

or `ropper`/`radar2` externally. The two gadgets we need:

```
0x00000000004007c3 : pop rdi ; ret        <- loads our arg into rdi
0x000000000040053e : ret                  <- plain ret, used as a stack aligner
```

The plain `ret` at `0x40053e` is included **before** the `pop rdi ; ret`
gadget purely to fix stack alignment: on x86-64, `call` instructions expect
`rsp` to be 16-byte aligned at the point of the call (per the SysV ABI).
Landing on `system@plt` with a misaligned stack can crash certain glibc
versions inside `system()` (it uses SSE instructions like `movaps` that
require 16-byte alignment). Throwing in an extra `ret` gadget shifts `rsp`
by 8 bytes, correcting the alignment.

![gadget search results](assets/05-gadgets.png)

---

## 6. Finding the string `"/bin/cat flag.txt"`

```
objdump -S -j .data split
```
The `split` binary has this string sitting in its `.data` section already
(no need to write it ourselves). Located it at:

```
0x0000000000601060   <- pointer to "/bin/cat flag.txt"
```

---

## 7. Building the ROP chain

Putting it all together, the stack layout after the overflow looks like:

```
[padding: 40 bytes of 'A']
[ret gadget]         0x40053e     <- stack alignment fix
[pop rdi ; ret]      0x4007c3
[data pointer]       0x601060     <- "/bin/cat flag.txt"
[system@plt]         0x400560
```

Execution flow once `pwnme` returns:
1. Returns into the `ret` gadget → just pops one value, aligns stack, falls to next return address
2. Returns into `pop rdi ; ret` → `rdi` = `0x601060` (our string pointer)
3. Returns into `system@plt` → calls `system("/bin/cat flag.txt")`
[solve.py](solve.py)
## 8. Running it


`pwnme` reads our 96-byte payload, overflows past the saved `rbp`, and
overwrites the return address with our gadget chain. Execution unwinds
straight into `system("/bin/cat flag.txt")`, printing the flag.

![successful run / flag output](assets/06-flag.png)

---

## Key takeaways

- **No PIE + no canary** made this a straightforward "hardcode everything" ROP chain — no leaks needed.
- The overflow offset (40 bytes) came directly from the disassembly: `buffer size (0x20) + saved rbp (8)`.
- `system@plt` and the target string were both already present in the binary — the whole challenge was really about **chaining gadgets to control `rdi` before a controlled call**, not finding new primitives.
- The extra `ret` gadget before `pop rdi ; ret` is a stack-alignment fix, a very common pattern in x86-64 ROP chains that people often forget until `system()` mysteriously segfaults.

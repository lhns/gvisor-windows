# Static asm guest: near calls and jumps through %fs memory (call/jmp *%fs:...),
# as Bun-compiled programs make them. The table of targets is in the TLS block;
# every callee checks that its return address is the one after its call.
# Prints "fscall ok" and exits 0, or exits with the number of the failed check.
.globl _start
.text
_start:
	# arch_prctl(ARCH_SET_FS, tls)
	mov $158, %eax
	mov $0x1002, %edi
	lea tls(%rip), %rsi
	syscall
	lea fn(%rip), %rax
	mov %rax, tls+16(%rip)
	lea target(%rip), %rax
	mov %rax, tls+24(%rip)

	# 1: call *%fs:disp32 (9 bytes)
	mov $1, %r12d
	lea ret1(%rip), %r13
	call *%fs:16
ret1:
	# 2: call *%fs:(%rax), 3 bytes: a window with the instructions before it
	mov $2, %r12d
	lea ret2(%rip), %r13
	mov $16, %eax
	call *%fs:(%rax)
ret2:
	# 3: scaled index, call *%fs:8(,%rcx,8)
	mov $3, %r12d
	lea ret3(%rip), %r13
	mov $1, %ecx
	call *%fs:8(,%rcx,8)
ret3:
	# 4: a register the callee must see unchanged across the veneer (rbx, the
	# usual scratch register, and r11)
	mov $4, %r12d
	lea ret4(%rip), %r13
	mov $0x1234, %ebx
	mov $0x5678, %r11d
	call *%fs:16
ret4:
	cmp $0x1234, %ebx
	jne fail
	cmp $0x5678, %r11d
	jne fail
	# 5: jmp *%fs:disp32
	mov $5, %r12d
	jmp *%fs:24
	jmp fail
target:
	mov $1, %edi
	lea msg(%rip), %rsi
	mov $10, %edx
	mov $1, %eax
	syscall
	xor %edi, %edi
	mov $231, %eax
	syscall
fn:
	cmp (%rsp), %r13
	jne fail
	cmp $4, %r12d
	jne 1f
	cmp $0x1234, %ebx
	jne fail
	cmp $0x5678, %r11d
	jne fail
1:	ret
fail:
	mov %r12d, %edi
	mov $231, %eax
	syscall
.data
msg: .ascii "fscall ok\n"
.balign 16
tls: .quad 0, 0, 0, 0, 0, 0, 0, 0

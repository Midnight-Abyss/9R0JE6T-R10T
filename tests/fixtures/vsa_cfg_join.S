/*
 * Deterministic x86-64 ELF fixture for CFG-joined register-indirect targets.
 * It is compiled by tests and analysed statically; it is never launched.
 */
.text
.globl _start
.type _start,@function
_start:
    test %edi, %edi
    je .Lright
    mov $target_a, %eax
    jmp .Ljoin
.Lright:
    mov $target_b, %eax
.Ljoin:
    call *%rax
    mov $60, %eax
    xor %edi, %edi
    syscall
.size _start, .-_start

.globl target_a
.type target_a,@function
target_a:
    ret
.size target_a, .-target_a

.globl target_b
.type target_b,@function
target_b:
    ret
.size target_b, .-target_b

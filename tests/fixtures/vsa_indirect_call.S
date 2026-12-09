/*
 * Deterministic x86-64 ELF static-analysis fixture.
 * This file is compiled by the test suite but the resulting program is never run.
 */
.text
.globl _start
.type _start,@function
_start:
    mov $target, %eax
    call *%rax
    mov $60, %eax
    xor %edi, %edi
    syscall
.size _start, .-_start

.globl target
.type target,@function
target:
    ret
.size target, .-target

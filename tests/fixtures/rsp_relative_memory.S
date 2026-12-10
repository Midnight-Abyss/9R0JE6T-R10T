/*
 * Deterministic x86-64 stack-frame fixture.
 * It is compiled and statically analysed; it is never launched.
 */
.text
.globl _start
.type _start,@function
_start:
    push %rbp
    mov %rsp, %rbp
    sub $0x20, %rsp
    mov %rax, 0x10(%rsp)
    mov -0x10(%rbp), %rbx
    leave
    ret
.size _start, .-_start

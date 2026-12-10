/*
 * x86-64 long-mode instruction with 67h address-size override.
 * Effective address is low32(next RIP + signed disp32), zero-extended.
 * The target is compiled and statically analysed; it is never launched.
 */
.text
.globl _start
.type _start,@function
_start:
    .byte 0x67, 0x8b, 0x05
    .long shared_state - . - 4
    ret
.size _start, .-_start

.data
.p2align 3
.globl shared_state
.type shared_state,@object
shared_state:
    .quad 0x12345678
.size shared_state, .-shared_state

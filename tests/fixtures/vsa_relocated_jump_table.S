/*
 * Deterministic ELF64 PIE fixture with RELATIVE relocations in a RELRO table.
 * The executable is compiled and inspected statically; it is never launched.
 */
.section .data.rel.ro,"aw",@progbits
.p2align 3
.globl jump_table
.type jump_table,@object
jump_table:
    .quad target_a
    .quad target_b
.size jump_table, .-jump_table

.text
.globl _start
.type _start,@function
_start:
    ret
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

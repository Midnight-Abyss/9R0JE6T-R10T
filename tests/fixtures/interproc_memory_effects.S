/*
 * Deterministic ELF fixture: caller invokes callee, which writes a global.
 * The executable is compiled and statically analysed; it is never launched.
 */
.data
.p2align 3
.globl shared_state
.type shared_state,@object
shared_state:
    .quad 0
.size shared_state, .-shared_state

.text
.globl _start
.type _start,@function
_start:
    call caller
    mov $60, %eax
    xor %edi, %edi
    syscall
.size _start, .-_start

.globl caller
.type caller,@function
caller:
    call callee
    ret
.size caller, .-caller

.globl callee
.type callee,@function
callee:
    movq $0x1234, shared_state(%rip)
    ret
.size callee, .-callee

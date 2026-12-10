# x64 EIP-Relative Addressing with the 67h Prefix

## Architectural rule

In 64-bit mode, ModR/M r/m=101 with mod=00 is instruction-pointer-relative. The 67h address-size override does not disable this form. Instead, the effective address is computed from the next 64-bit RIP plus the signed disp32, then truncated to 32 bits and zero-extended.

Morrow therefore resolves:

    EA = zero_extend_32((instruction_va + instruction_size + signed_disp32) mod 2^32)

This is not the same as treating EIP as a general-purpose base register, nor is it valid for arbitrary x86 compatibility-mode memory operands.

## Decoder contract

The pure-Python recursive disassembler:

- recognizes 67h as an address-size override in x64 mode;
- retains the prefix in the instruction byte sequence and instruction length;
- emits EIP-relative syntax for the ModR/M r/m=101 form;
- uses 32-bit address registers for SIB forms under the override;
- leaves unsupported x86 16-bit address-size override decoding fail-closed.

## Memory-dataflow contract

The memory resolver accepts an EIP-relative expression only when:

- architecture is x64;
- exact instruction bytes contain the 67h prefix;
- instruction VA and exact encoded size are available.

It computes the low-32-bit effective address and zero-extends it into the link-time image address space. Without the prefix or exact length, the access remains unresolved and does not create a reaching definition or alias.

## Validation

A compiled ELF fixture uses a 67h-prefixed ModR/M memory load targeting a data symbol. The unified analysis pipeline verifies the recovered address against the linked symbol VA. The binary is compiled and statically analysed; it is never executed.

## References

- Intel 64 and IA-32 Architectures Software Developer's Manual, Volume 2A, section 2.2.1.6, RIP-Relative Addressing.
- AMD64 Architecture Programmer's Manual, Volume 1, section 2.2.5, RIP-Relative Addressing.

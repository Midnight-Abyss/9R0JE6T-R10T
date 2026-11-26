# Phase 16 — Object Capacity Correlation

Phase 16 correlates conservative allocation-size evidence with memory API destination arguments.

## Coverage

- Recognizes same-function `malloc` and `calloc` calls with constant allocation arguments.
- Recovers direct register aliases from the allocator's `rax` return value.
- Correlates those aliases with bounded memory API destinations from Phase 15.
- Compares recovered constant allocation capacity with recovered constant copy length.
- Emits:
  - `WITHIN_RECOVERED_CAPACITY`
  - `POTENTIAL_CAPACITY_MISMATCH`
  - `UNKNOWN_CAPACITY`
  - `UNKNOWN_LENGTH`

## Interpretation

`POTENTIAL_CAPACITY_MISMATCH` means a constant copy length is larger than a statically recovered allocation size for the same local pointer alias. It is a review lead requiring manual validation of the disassembly, allocator semantics, pointer lifetime, and actual API arguments.

It is **not** an exploitability claim or proof of a vulnerability.

## Deliberate limits

- x64 only.
- SysV and Win64 allocation argument registers are supported.
- Only constant malloc/calloc sizes are recovered.
- Only direct same-function rax -> register aliases are modeled.
- Stack-local capacity is not inferred from sub rsp frame size or stack offsets.
- Pointer arithmetic, struct-field offsets, realloc, custom allocators, wrappers, spills, and interprocedural aliases are not modeled.
- Unknown capacity remains unknown rather than being guessed.

The phase is static-analysis evidence intended to drive the next manual reverse-engineering step.

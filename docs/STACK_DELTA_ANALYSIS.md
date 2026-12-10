# CFG Stack-Delta Analysis

## Contract

Morrow tracks RSP/ESP and RBP/EBP deltas relative to the function-entry stack pointer. It records per-instruction states and feeds those states into memory-dataflow location resolution.

An RSP/ESP-relative memory access is normalized only when the stack delta is known at that instruction. When RBP/EBP is also known, the access is converted to the RBP-relative frame coordinate so it can alias existing frame-pointer-relative accesses. Otherwise it uses the entry-RSP coordinate.

## Supported transfer rules

- push / pop adjust the stack pointer by the architecture word size.
- add / sub with a bounded immediate adjust RSP/ESP or RBP/EBP.
- mov rbp, rsp and mov rsp, rbp transfer a known frame delta.
- Simple lea from RSP/ESP or RBP/EBP plus a constant displacement is supported.
- leave, ret, inc, and dec have bounded explicit transfer rules.
- call is modeled as net-zero stack movement after return under the supported x86 ABI.

## Join and loop policy

At a CFG join, a delta survives only when all currently available predecessor states agree exactly. Loop back-edges are incorporated through a bounded worklist. A loop that changes the stack depth, a dynamic stack adjustment, an alignment mask, a partial stack-register write, or an unknown instruction write invalidates the affected delta. Malformed CFG successors, duplicate instruction ownership, and worklist exhaustion discard all per-instruction stack states.

## Memory-dataflow integration

memory_dataflow.py consumes the per-instruction state. Resolved RSP/ESP accesses are represented as stack_frame accesses with the selected frame base, delta, and displacement retained as provenance. Unresolved stack-pointer expressions remain stack_pointer_unstable; they do not create byte-level reaching definitions or aliases.

## Bounds and limitations

- x86 and x86-64 only.
- At most 512 CFG blocks and 50,000 instructions per function.
- Worklist budget defaults to max(32, reachable blocks × 16).
- Dynamic alloca, and rsp alignment masks, custom stack switching, interrupt/exception stack transitions, red-zone semantics, and custom calling conventions are not modeled.
- EIP-relative address-size behavior, absolute runtime stack addresses, and stack contents are not inferred.
- The analysis is static evidence only; it does not prove runtime path feasibility.

## Validation

Unit tests cover prologues/epilogues, frame-pointer and entry-RSP coordinates, identical and divergent CFG joins, dynamic allocation, loop stack imbalance, malformed CFGs, partial ESP writes, and budget exhaustion. A compiled ELF fixture verifies an RSP-relative store aliases an RBP-relative load in the unified static pipeline. The target is compiled and analysed but never executed.

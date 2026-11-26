# Phase 15 — Memory API Call-Site and Bounds Triage

Phase 15 adds instruction-level call-site evidence for common memory and string APIs.

## Coverage

The analyzer recognizes calls to:
- Bounded memory operations: `memcpy`, `memmove`, `memset`
- Bounded string/format operations: `strncpy`, `strncat`, `snprintf`, `vsnprintf`
- Unbounded string/format/input operations: `strcpy`, `strcat`, `sprintf`, `vsprintf`, `gets`

For x64, it snapshots recently established argument-register values under an explicit ABI assumption (SysV by default; Win64 selectable through `state.facts["abi"]`). It records call-site VA, recovered register values, and constant length arguments where available. Results are attached to deep function analysis and summarized in the analyst context packet.

## Interpretation

An unbounded API call is a review lead, not a vulnerability finding. A constant copy length is not evidence of an overflow without a trustworthy destination-capacity model. This phase does not infer taint, object extents, stack-slot lifetime, heap allocation sizes, or runtime feasibility.

## Known limitations

- x86 stack-passed arguments are not recovered.
- The backward scan is bounded to the preceding 16 instructions.
- Register clobbers, aliases, spills, complex expressions, and interprocedural values are not fully modeled.
- ABI selection must match the target; SysV is the default and Win64 must be selected explicitly.
- Indirect calls and unresolved import operands may not be recognized.
- ARM64 and other architectures are explicitly unsupported by this pass.

All results are heuristic triage evidence and require manual validation against disassembly, calling convention, and object-size evidence.

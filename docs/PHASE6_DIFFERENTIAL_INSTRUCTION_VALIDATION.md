# Phase 6 — Differential Instruction Validation

## Objective

Introduce a reference-backed audit path for the existing x86/x86-64 decoder and remove a host-dependent function-indexer test assumption.

## Implementation

- Added `reverse_forge.instruction_validation.validate_x86_stream`.
- Capstone is used as an independent reference decoder when installed.
- Local and reference instruction boundaries and mnemonics are compared at matching virtual addresses.
- Results distinguish `match`, `mismatch`, `unsupported`, `reference_undecodable`, and `invalid_local_decode`.
- Pseudo-decode outputs such as `db`, generic VEX/EVEX placeholders, and generic architecture placeholders are never promoted to a successful match.
- The validator is an audit utility; it does not silently replace the production decoder or change recursive traversal.
- The function-indexer concordance test now uses the repository's deterministic compiled C fixture rather than assuming the host `/bin/ls` is unstripped and exposes `main`.

## Validation coverage

- Known x86-64 instruction sequence: boundary sizes and mnemonics compared with Capstone.
- Unsupported local opcode: explicitly reported as unsupported.
- Invalid architecture mode: rejected.
- Function discovery: expected symbols checked against a deterministic ELF fixture.

## Scope and limitations

- The differential utility currently supports x86 and x86-64 only.
- Linear decoding is used for comparison; it does not establish control-flow reachability or function boundaries.
- Capstone is a reference implementation, not an architectural specification. A disagreement is evidence requiring triage, not automatic proof that either decoder is correct.
- Operand text and semantic flag effects are not yet compared.
- ARM64 and RISC-V differential validation, conditional-branch semantic checks, and compiler-generated PE fixtures remain future work.
- No binary is executed. No authorization, HIL, patching, or dynamic-execution behavior is changed.

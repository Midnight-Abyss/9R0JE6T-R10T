# Phase 12 — Intra-Procedural Register Dataflow

Phase 12 adds a bounded x86/x64 register def-use pass over each function's decoded instruction
listing. Other architectures return an explicit unsupported-architecture limitation rather than
being interpreted using x86 register rules. It records a prior register definition when a later instruction reads that
register, and invalidates common volatile register definitions at call boundaries.

## Output

Each deeply analyzed function receives a `register_dataflow` record containing:
- `chains`: definition/use instruction addresses, register, mnemonics, and heuristic confidence
- `chain_count`: number of observed chains before the output cap
- `limitations`: explicit statements about the analysis model

The analyst context packet shows a small sample of these observations.

## Interpretation limits

This is a linear-order heuristic, not a path-sensitive CFG fixed-point analysis.
It does not normalize all partial-register aliases, model stack or memory values,
track flags, prove feasible branches, or propagate values across function arguments.
A register def-use observation is not proof of runtime data propagation or a
vulnerability. Call-boundary invalidation uses a conservative union of common
x86-64 volatile registers; architecture-specific ABI handling remains future work.

The workflow also now degrades gracefully when an artifact has no recoverable
file-backed executable function: it records an explicit zero-confidence evidence
item and continues to the configured HIL gate instead of failing the investigation.

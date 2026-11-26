# Phase 14 — CFG-Aware Stack-Slot Dataflow

Phase 14 extends Phase 13's register reaching-definition analysis with conservative stack-slot observations.

## Analysis model

- Recognizes constant-displacement memory operands based on `[rbp +/- constant]`, `[ebp +/- constant]`, `[rsp +/- constant]`, and `[esp +/- constant]`.
- Models common explicit stack-slot loads, stores, and read-modify-write operations.
- Propagates stack-slot definitions across recovered CFG predecessor edges using a bounded forward may-analysis.
- Unions definitions at branch joins and records instruction-address provenance for stack-slot reads.
- Adds `cfg_stack_dataflow` to each deep function analysis and a compact sample to the analyst context packet.

## Interpretation limits

This is not general memory SSA, alias analysis, or taint analysis. Only direct constant-displacement stack operands are tracked. RSP-relative offsets are syntactic and are not normalized across stack-pointer adjustments, pushes, pops, calls, alignment, or dynamic allocation. Implicit stack effects and non-stack memory are excluded. Object sizes, write lengths, buffer capacities, and runtime feasibility are not inferred.

A reaching stack-slot definition is heuristic evidence only. It does not establish that a user-controlled value reaches a sink or that a bounds violation exists.

## Regression contract repairs

The phase also corrects two stale assertions exposed by Phase 13 CI:
- The planner test now bounds its first-stage assertion to one requested planning step.
- The workbench persistence contract checks the actual quoted `Authorization` header key used by the current UI.

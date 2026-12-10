# Interprocedural Memory-Effect Summaries

## Contract

Morrow derives bounded **may** memory effects from existing per-function memory-dataflow observations and propagates global read/write ranges across recovered direct calls. The summary is evidence aggregation, not a new alias-analysis engine.

- Global ranges are propagated from caller to callee and back through a bounded call-graph fixed point.
- Stack-frame reads and writes remain local to the function that owns the frame; they are not copied into the caller's frame.
- Unknown memory accesses, non-converged memory analysis, external calls, unresolved calls, and unanalysed callees retain unknown-effect flags.
- VSA-derived indirect targets are listed separately as candidate-only. They do not become direct call edges and their effects are not merged into authoritative transitive summaries.
- Effects are may-effects. No branch-feasibility proof or must-effect claim is made.

## Input evidence

The summary consumes:

- function identity and virtual address from function analyses;
- resolved global and stack-frame access rows from memory_dataflow;
- memory-dataflow convergence and unknown-access telemetry;
- direct call-site target addresses from call_site_analysis;
- independently validated VSA function-entry candidates, for candidate-only reporting.

Only resolved accesses with a positive bounded width are converted into ranges. Overlapping or adjacent ranges are merged while preserving a bounded list of source instruction addresses.

## Call-graph propagation

A direct call edge is admitted only when its target address matches a recovered function analysis and the target is not a PLT stub. PLT/import calls and unresolved/indirect calls are recorded as unknown side effects. Calls to functions outside the bounded analyzed set are also unknown.

The fixed-point iteration unions each function's direct global effects with the current may-effects of its recovered direct callees. Recursive components are supported. If the iteration budget is exhausted, transitive claims are discarded back to direct effects and summaries are marked partial/unknown.

## Bounds

- At most 512 function analyses.
- At most 10,000 call sites across the summary.
- At most 100,000 memory accesses per function.
- At most 4,096 merged ranges per function and region.
- At most 512 fixed-point iterations by default.

Exceeding a data budget marks the affected summary incomplete; no absence-of-evidence no-effect claim is emitted.

## Explicit limitations

- Heap object identity, allocation lifetime, field-sensitive aliasing, and escaped-pointer identity are not modeled.
- Stack-frame effects are local; ABI-aware stack argument effects are not propagated.
- Full GOT/PLT memory semantics and relocation-backed global access modeling remain separate work.
- Indirect call candidates do not propagate effects until a future sound target-set policy can distinguish complete target sets from heuristics.
- This summary does not establish exploitability, runtime reachability, or semantic equivalence.

## Validation

Unit tests cover direct caller/callee propagation, stack-frame isolation, recursive call graphs, unknown external and unresolved calls, candidate-only indirect targets, incomplete memory dataflow, and iteration-budget exhaustion. A compiled ELF fixture verifies a caller inherits a callee's global write in the unified static pipeline; the target is compiled and analysed but never executed.

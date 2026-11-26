# Phase 13 — CFG-Aware Reaching Definitions

Phase 13 adds a bounded forward may-analysis over recovered x86/x64 control-flow graphs.

## Analysis model

- Reconstructs each basic block's instruction range from its start address and the next block start, using the full decoded instruction listing rather than the CFG display's truncated instruction preview.
- Builds predecessor/successor relationships from the indexer's recovered CFG.
- Restricts propagation to blocks reachable from the function entry block.
- Computes reaching-definition IN/OUT sets to a bounded fixed point.
- Unions definitions at join points and records register uses with their reaching definition addresses.
- Normalizes common partial-register names to their base GPR family and kills common volatile GPR definitions at call boundaries.

Each deep function analysis now includes `cfg_register_dataflow`; the context packet exposes a small sample, convergence status, and reachable-block count.

## Interpretation limits

This is a may-analysis over the recovered CFG, not path-sensitive symbolic execution. Incorrect or missing CFG edges affect results. Register aliases are grouped by base family, but partial-width and zero-extension semantics are not exact. Stack/memory values, flags, branch predicates, and interprocedural arguments remain outside the model. Join-point union means a definition may reach a use along some modeled path; it does not establish that the path is feasible or that the value reaches a runtime sink.

The phase also repairs a pre-existing indentation error in `tests/test_phase201_210_workbench_and_indexer_overhaul.py` that caused full-suite test collection to fail before tests could execute.

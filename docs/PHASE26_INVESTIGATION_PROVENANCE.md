# Phase 26 — Investigation Provenance and Execution History

## Objective

Make the adaptive investigation loop auditable by preserving every strategy execution, identifying targets independently of mutable ranking metadata, and recording evidence changes per domain.

## Stable identity contract

A target identity is derived from:
- the analyzed artifact SHA-256;
- the target kind;
- the ordered evidence path, or an explicit target ID when supplied.

Target rank, score, confidence, basis text, and mutable metadata are excluded. The strategy/target identity combines this stable target identity with the strategy ID. This prevents a target from being treated as new merely because its rank or descriptive metadata changes.

When a target has no explicit ID or evidence path, the identity fallback uses only the stable metadata fields `function`, `call_va`, `api`, and `object_id`.

## Execution trace

The Phase 25 `investigation_iteration` result is upgraded to version 3 and retains:
- the initial Phase 23 strategy result;
- each adaptive strategy result, including actions and refreshed/skipped commands;
- stable target and strategy/target identities;
- per-cycle evidence fingerprints before and after execution;
- per-domain evidence deltas for function analyses, evidence graph, graph queries, investigation targets, and investigation focus;
- status and cycle ordering.

The initial Phase 23 execution is retained as the first history record. Its pre-execution evidence snapshot is unavailable because it predates the Phase 26 trace boundary; the record explicitly leaves `evidence_before` unset rather than fabricating a baseline.

The existing `iterations` field remains for compatibility. The richer `execution_history` field is additive.

## Bounds and safety

- The existing maximum of five adaptive executions remains unchanged.
- No target binary execution or dynamic instrumentation is introduced.
- Existing strategy execution and authorization boundaries remain authoritative.
- Evidence fingerprints describe state changes; they do not prove correctness, runtime reachability, taint, exploitability, or vulnerability severity.
- Full executor results are copied into the trace so later executions cannot overwrite earlier records.

## Regression coverage

`tests/test_phase26_investigation_provenance.py` covers:
- target identity stability across rank, score, and metadata changes;
- target identity changes when the evidence path changes;
- retention of the initial and each adaptive executor result;
- per-domain evidence delta recording;
- deduplication when a refreshed target retains the same stable identity.

## Verification status

CI is the authority for test and build verification. This document describes the implementation contract; it does not claim that CI has passed.

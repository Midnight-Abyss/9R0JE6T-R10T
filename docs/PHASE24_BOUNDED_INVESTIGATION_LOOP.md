# Phase 24 — Bounded Evidence Refresh and Re-Ranking Loop

Phase 24 closes the adaptive investigation loop introduced by Phases 22–23.

## Pipeline

prioritize_investigations
        ↓
expand_investigation
        ↓
plan_investigation_strategy
        ↓
execute_investigation_strategy
        ↓
iterate_investigation
        ↓
correlate_function_flows

## Iteration model

`iterate_investigation` consumes the completed Phase 23 execution result and performs bounded refresh cycles using existing static-analysis primitives:

1. rebuild the evidence graph;
2. refresh bounded graph queries;
3. re-rank investigation targets;
4. expand the selected target;
5. re-plan the evidence-gap strategy;
6. compare the refreshed evidence packet against the previous iteration.

The loop records the previous and selected target rank, evidence-change status, target count, and strategy status for each iteration.

## Stopping conditions

The loop stops when one of these conditions is reached:

- `NO_EVIDENCE_CHANGE` — refreshed evidence converged;
- `TARGET_EXHAUSTED` — no ranked investigation targets remain;
- `NO_EXECUTABLE_STRATEGY` — the refreshed strategy catalog is empty;
- `STRATEGY_NOT_COMPLETED` — Phase 23 execution was blocked or skipped;
- `MAX_ITERATIONS` — the hard bound of three refresh iterations was reached.

## Safety and analytical boundary

The loop is static-analysis-only. It never executes the target binary, performs runtime taint inference, claims exploitability, assigns vulnerability severity, or recursively invokes the broad orchestrator.

The rank changes are triage signals showing how refreshed evidence changes investigation priority. They are not vulnerability severity scores.

## Provenance

The resulting `investigation_iteration` fact contains:

- loop status;
- iteration count and hard bound;
- per-iteration evidence-change state;
- previous and selected target rank;
- refreshed target count;
- refreshed strategy status;
- deterministic stopping reason;
- final selected target.

This makes the adaptive loop observable instead of silently rerunning analysis.
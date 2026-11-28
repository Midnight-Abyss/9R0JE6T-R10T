# Phase 23 — Evidence-Gap Strategy Execution

Phase 23 turns the Phase 22 strategy recommendation into a bounded execution step.

## Pipeline

```text
prioritize_investigations
        ↓
expand_investigation
        ↓
plan_investigation_strategy
        ↓
execute_investigation_strategy
        ↓
correlate_function_flows
```

## Execution model

The executor consumes the first deterministic strategy from `investigation_strategy`.

- `instruction_dataflow` / `capacity_resolution` / `function_api_context`
  - resolve the selected target's function;
  - run a single targeted function analysis;
  - replace the corresponding function evidence;
  - record before/after evidence fingerprints.
- `object_relationship_expansion`
  - refresh the evidence graph and bounded graph queries from current facts.
- `refresh_investigation_queue`
  - rebuild investigation targets, expand the selected target, and re-plan the strategy.
- `static_evidence_review`
  - preserve the existing evidence packet without unnecessary execution.

## Freshness boundary

Phase 23 does **not** blindly rerun completed pipeline commands. A strategy may reference commands that already completed during the broad analysis pass; the executor instead invokes a bounded targeted refresh primitive and records which pipeline concepts were refreshed.

## Provenance

`strategy_execution` records:

- selected strategy;
- target rank;
- actions performed;
- refreshed command concepts;
- skipped commands;
- evidence-changed status;
- evidence-before/evidence-after fingerprints where applicable;
- explicit limitations.

The context packet exposes this execution result under `STRATEGY EXECUTION`.

## Safety and analytical boundary

Execution remains static analysis only. It does not execute the target binary, infer runtime taint, claim exploitability, assign vulnerability severity, or bypass analyst-controlled investigation rank selection.

## Regression repair

Phase 22's merged CI exposed three stale regressions:

1. planner simulation omitted `plan_investigation_strategy`;
2. planner step counts did not include the new execution stage;
3. the Phase 22 capacity test assumed its gap was first even though the fixture intentionally exposed multiple gaps.

Phase 23 updates those expectations and adds direct strategy-execution coverage.

# Phase 25 — Adaptive Strategy Execution Loop

Phase 25 upgrades Phase 24's evidence refresh loop into an actual adaptive investigation cycle. It executes successive, distinct strategies from the refreshed strategy plan instead of repeatedly rebuilding evidence without executing the newly selected strategy.

## Pipeline

```text
Initial Phase 23 strategy execution
        ↓
Refresh evidence graph and graph queries
        ↓
Re-rank investigation targets
        ↓
Expand selected target
        ↓
Plan evidence-gap strategies
        ↓
Select next unattempted strategy
        ↓
Execute one bounded strategy
        ↓
Compare evidence fingerprints
        ↺ (only while evidence progresses and policy permits)
```

## Execution contract

- The first strategy executed by Phase 23 is recorded as already attempted for its selected target.
- Each adaptive cycle refreshes the graph, queries, target ranking, selected evidence packet, and strategy plan.
- The loop chooses the highest-priority strategy that has not already been attempted for the same target identity.
- The existing Phase 23 executor performs the selected strategy; the loop does not duplicate its execution logic.
- A strategy execution result and per-cycle evidence delta are retained in the iteration history.
- Strategy ordering is not itself treated as evidence change.

## Analyst-controlled bound

The `analyze` CLI accepts:

```bash
python3 -m reverse_forge.cli analyze -i ./sample.bin --investigation-max-iterations 4
```

The default remains 3 additional strategy executions. Valid values are 1–5; values outside that range are rejected. Five is the hard ceiling and cannot be raised through CLI input.

## Stopping conditions

- `NO_EVIDENCE_CHANGE` — a completed strategy produced no new evidence or triage change.
- `TARGET_EXHAUSTED` — the refreshed investigation queue is empty.
- `NO_EXECUTABLE_STRATEGY` — the refreshed plan is blocked or empty.
- `STRATEGIES_EXHAUSTED` — every strategy for the current selected target was already attempted.
- `STRATEGY_EXECUTION_BLOCKED` — the selected strategy could not complete.
- `MAX_ITERATIONS` — the configured bound was reached.

## Provenance

Each cycle records its strategy ID, selected rank, execution status, evidence-change result, executor evidence-change signal, action count, and queue size. The final result records the configured bound, cycle count, stop reason, final target, and pending strategy IDs.

## Safety boundary

This phase remains static-analysis-only. It invokes only existing registered analysis primitives and the bounded Phase 23 executor. It does not execute the target binary, initiate dynamic instrumentation, bypass HIL controls, infer runtime taint, or claim exploitability or vulnerability severity.

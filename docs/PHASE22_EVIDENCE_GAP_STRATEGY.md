# Phase 22 — Evidence-Gap Investigation Strategy

Phase 22 adds a deterministic strategy-planning stage after targeted investigation expansion.

## Pipeline

```
prioritize_investigations
        ↓
expand_investigation
        ↓
plan_investigation_strategy
        ↓
correlate_function_flows
```

The new stage consumes the selected target and its existing evidence packet. It does not execute a new analysis or mutate the evidence graph.

## Strategy selection

The planner currently recognizes:

- `instruction_dataflow` — instruction evidence exists without local dataflow relationships.
- `object_relationship_expansion` — object evidence lacks alias/usage relationships.
- `function_api_context` — an API endpoint is present without matching function evidence.
- `capacity_resolution` — memory-object capacity or copy length remains unknown.
- `static_evidence_review` — fallback when no stronger evidence gap is identified.
- `refresh_investigation_queue` — blocked state when the selected target is invalid or absent.

Each strategy includes a deterministic reason and the registered analysis commands that would be relevant to closing the gap.

## Important boundary

Phase 22 is a **planner**, not an executor. A strategy recommendation is not evidence that the corresponding condition exists at runtime, and naming a command does not automatically re-run it. This keeps analysis policy deterministic and prevents an evidence-gap heuristic from silently turning into an execution decision.

Phase 23 can consume this strategy object and implement bounded strategy execution with freshness checks and explicit evidence provenance.

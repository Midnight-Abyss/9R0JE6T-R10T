# Phase 17 — Deterministic Static Evidence Graph

Phase 17 introduces a normalized evidence graph over the static observations already produced by the orchestrator.

## Objective

Turn isolated phase outputs into reusable evidence relationships so later analysis stages can query the same evidence instead of reimplementing individual heuristics.

## Graph model

### Nodes

- `function`
- `instruction`
- `register`
- `stack_slot`
- `object`
- `api`
- `string`

### Edges

- `contains`
- `defines`
- `uses`
- `aliases`
- `allocates`
- `passes_to`
- `calls`
- `references`
- `xref:<kind>`

Every edge carries evidence, confidence, and provenance.

## Pipeline position

`identify → strings/functions → capabilities/xrefs → prioritize → deep analysis → evidence graph → call-flow correlation → context → dossier`

The graph consumes existing Phase 12–16 observations:

- register def-use
- CFG-aware register reaching definitions
- CFG-aware stack-slot dataflow
- memory API call-site triage
- object capacity correlation
- decoded call targets
- referenced strings
- static cross-references

## Interpretation

This is a **static provenance/evidence graph**, not full taint analysis or pointer analysis. It does not claim that a value reaches a sink at runtime.

Unknown evidence remains unknown. Existing confidence and limitations are preserved rather than upgraded by graph construction.

## Determinism

Node IDs and edge IDs are normalized and sorted. Duplicate relationships are collapsed by `(source, kind, target)` while preserving the first deterministic provenance record.

## Next analytical use

Future phases can query this graph for object→operation→sink paths, register/object alias chains, function/API relationships, and evidence-backed investigation queues without creating another isolated heuristic subsystem.
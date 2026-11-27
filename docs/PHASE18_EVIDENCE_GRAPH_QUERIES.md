# Phase 18 — Deterministic Evidence Graph Queries

Phase 18 turns the Phase 17 graph into a reusable query surface.

## Queries

- bounded object → API paths through explicit `aliases`, `passes_to`, and `calls` edges
- bounded object alias chains
- deterministic traversal and result ordering
- confidence retained from traversed evidence

## Pipeline

`deep analysis → evidence graph → evidence queries → call-flow correlation → context → dossier`

## Safety / interpretation

Queries do not create new pointer-analysis facts. A returned path means that the static evidence graph contains that relationship; it does not prove runtime data flow, exploitability, or vulnerability.

Traversal is depth-bounded and cycle-aware to avoid graph explosion.
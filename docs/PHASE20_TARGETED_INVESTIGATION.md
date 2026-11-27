# Phase 20 — Targeted Investigation Expansion

Phase 20 converts the ranked investigation queue into a bounded evidence packet.

## Behavior

- Selects the first target from the deterministic Phase 19 ranking.
- Resolves target path identifiers against the existing static evidence graph.
- Includes directly incident graph edges, bounded to 100.
- Includes matching function-level memory API and object-capacity observations when the target identifies a function.
- Records whether resolution was complete, partial, or had no targets.

## Pipeline

evidence queries → investigation prioritization → targeted evidence expansion → call-flow correlation → context/dossier

## Safety and interpretation

This stage does not execute the binary, invoke dynamic instrumentation, infer new taint,
or mutate the graph. Missing graph matches are reported as partial evidence, not
as proof that a relationship does not exist. The selected target is the highest
ranked target; analyst-controlled target selection is a subsequent interface feature.

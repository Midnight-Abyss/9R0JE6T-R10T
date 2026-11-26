# Phase 8 — Automated Analysis Orchestrator

## Objective

Turn 9R0JE6T-R10T from a collection of individually callable reverse-engineering
capabilities into a stateful, dependency-aware analysis engine.

The operator supplies one binary. The engine executes a deterministic command
chain, stores structured facts, and replans after every result.

## Architecture

```
binary
  |
  v
AnalysisState <-----------------------------+
  |                                         |
  v                                         |
AnalysisPlanner --> AnalysisCommandRegistry  |
  |                                         |
  v                                         |
execute command                              |
  |                                         |
  v                                         |
CommandResult --> normalize facts -----------+
  |
  v
context packet / dossier
```

The structured state is authoritative. The generated context packet is a view
of that state and can later be supplied to an LLM without allowing model output
to directly mutate execution policy.

## Current command chain

1. `identify_binary`
2. `extract_strings`
3. `index_functions`
4. `detect_capabilities`
5. `extract_xrefs`
6. `build_context`
7. `build_dossier`

Dependencies are explicit. A command cannot run until its required facts exist.

## CLI

The Phase 8 CLI entry point is:

```bash
python3 -m reverse_forge.cli analyze -i ./sample.exe
```

Use `--max-steps` to bound execution and `--output` to persist the state JSON.

## Design boundary

This phase intentionally does not execute a target binary. Dynamic analysis remains
behind the existing authorization/HIL controls. Phase 8 is static orchestration only.

## Why this matters

This is the foundation for the intended Zenmap-like workflow:

```
input -> reconnaissance -> facts -> correlation -> next action -> facts -> ...
```

The next phase can add objective-aware branching, function-level deep analysis,
and external-tool adapters without replacing the state model.

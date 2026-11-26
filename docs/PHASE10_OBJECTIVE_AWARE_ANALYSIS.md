# Phase 10 — Objective-Aware Adaptive Analysis

Phase 9 introduced evidence-ranked function analysis. Phase 10 makes that ranking
analyst-directed without changing the deterministic execution engine.

## CLI

```bash
python3 -m reverse_forge.cli analyze -i ./sample.exe --objective network
python3 -m reverse_forge.cli analyze -i ./sample.exe --objective persistence
python3 -m reverse_forge.cli analyze -i ./sample.exe --objective credential-access
python3 -m reverse_forge.cli analyze -i ./sample.exe --objective vulnerability-research
```

Supported objectives are `general`, `network`, `persistence`,
`credential-access`, and `vulnerability-research`.

## Ranking model

- Function names and function kind provide symbol-level signals.
- Xref source addresses are mapped to containing function ranges.
- Imported API names and instruction previews are matched against the selected
  objective profile and attributed to the function containing the xref instruction.
- Capability matches are retained as binary-level context. They are not incorrectly
  copied as function-local evidence.
- The top 12 targets remain bounded and are then passed to the existing deep-analysis
  stage.

The objective is explicit CLI input and is recorded in the analysis state/context.
It is not inferred from binary contents and cannot change the registered command set.

## Safety and limitations

This phase remains static-only. It does not execute the target, generate exploit
payloads, or enable dynamic actions. API/xref correlation is heuristic: stripped
binaries, indirect calls, unresolved imports, and incomplete function boundaries can
reduce attribution quality. A score is prioritization evidence, not a vulnerability
finding or proof of behavior.

## Validation

Unit tests use synthetic function ranges and xrefs to prove that network and
persistence objectives rank different function-local callsites.

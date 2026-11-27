# Phase 21 — Analyst-Controlled Investigation Selection

Phase 21 makes the Phase 20 investigation expansion controllable without changing the deterministic ranking algorithm.

## CLI

The analyze command accepts an optional one-based rank from the generated investigation queue:

```bash
python3 -m reverse_forge.cli analyze -i ./sample.bin --investigation-rank 3 --output analysis.json
```

- Omit `--investigation-rank` to preserve the existing behavior: expand rank 1.
- Supply a positive rank to expand that exact queue item.
- If the requested rank is not present, the result is `INVALID_SELECTION`; the engine does not silently fall back to another target.
- The selected rank is recorded in the serialized analysis state and the selected target remains visible in `investigation_focus`.

## Selection contract

Selection happens after the evidence queue has been generated. It does not alter scoring, reorder targets, mutate graph evidence, or grant execution permissions. Queue ranks are run-specific and should be read from the same analysis result before choosing a target.

## Safety and interpretation

This is analyst-directed static evidence selection only. It does not execute the binary, run dynamic instrumentation, infer new taint, or establish exploitability. An invalid rank produces an explicit empty selection state rather than silently investigating a different target.

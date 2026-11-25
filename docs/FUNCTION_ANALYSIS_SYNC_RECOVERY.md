# Function-analysis synchronization recovery

## Objective

Ensure a selected function produces one coherent, target-bound analysis state across the CFG, linear disassembly, decompiler, IR, hex view, and byte inspector.

## Reconnaissance findings

- The workbench already requests per-function bundles from `GET /api/function` and updates the CFG, disassembly, decompiler/IR, and hex panes.
- Function selection requests had no ordering guard. If an analyst selected functions quickly, a slower earlier response could overwrite the most recent selection.
- Byte-inspector requests also had no ordering guard, so an earlier address lookup could overwrite a later address selection.
- `WholeBinaryFunctionIndexer.analyze_function` silently redirected an unmapped virtual address to the entry point.
- If the recursive decoder returned no instructions, the indexer synthesized a one-byte `ret` instruction and returned it as if it came from the target.
- The indexer accepted malformed or out-of-range addresses without a clear input contract.

## Implemented

### Function selection transaction

- Added a monotonically increasing function-selection request sequence.
- A response is ignored if a newer function selection or binary-load request has superseded it.
- The response address must normalize to the exact requested address.
- The bundle must contain decoded instructions and correctly typed CFG, hex, C, P-Code, ESIL, and VEX fields before it is applied.
- Pane state is committed only after validation. Failed requests retain the previous coherent analysis view instead of partially updating it.
- Empty hex results now clear the previous function's hex rows rather than leaving stale bytes visible.

### Byte-inspector transaction

- Added a separate request sequence for byte-inspector requests.
- Late responses are discarded when a newer address selection or binary-load request has occurred.
- Starting a new binary load invalidates outstanding function and inspector requests.

### Indexer and API behavior

- Function addresses are normalized and checked for integer type and 64-bit range.
- Unmapped addresses and addresses with no available bytes now raise explicit errors.
- Empty decoder output is an analysis failure; no synthetic `ret` instruction is generated.
- The function API maps address-validation failures to HTTP 400 while preserving HTTP 500 for unexpected server errors.

## Security and evidence semantics

- The function endpoint continues to use the explicitly selected, validated binary path.
- This phase does not add dynamic execution, patching, or other side effects.
- No authentication, RBAC, or HIL boundary was weakened.
- No placeholder instruction, CFG, or decompiler output is substituted for a failed decode.

## Regression coverage added

`tests/test_function_analysis_sync.py` covers unmapped and malformed addresses, rejection of synthetic decode output, API client-error semantics, stale function/inspector response guards, and hex-pane state replacement.

## Validation status

Tests have been added but have **not** been executed in a clean local environment or confirmed by GitHub Actions. Browser-level rapid-selection testing and runtime validation against real ELF and PE samples remain outstanding.

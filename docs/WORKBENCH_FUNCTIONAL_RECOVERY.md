# Workbench Functional Recovery — Phase 0 Findings

**Branch:** `recovery/functional-loading-state`  
**Scope:** Web workbench startup, binary loading, and operation target selection  
**Status:** Initial source-level remediation; runtime/browser validation still required.

## Confirmed defects

### WF-001 — Fabricated analysis state on startup

The browser-side `appData` object contained a pre-populated ELF/x86-64 workspace at address `0x4730`, including function names, section metadata, mitigations, disassembly, CFG blocks, and pseudocode. The page also copied `PRELOADED_FUNCS` and `PRELOADED_BUNDLES` into the active UI during `DOMContentLoaded`.

**Impact:** An operator could see analysis artifacts before loading a target binary. The interface did not reliably distinguish demo content from target-derived evidence.

**Remediation in this branch:** Initialize the workbench with empty state and an explicit “No binary loaded” status. Do not hydrate the active workspace from the embedded demo bundle.

### WF-002 — Failed API requests could be reported as successful analysis

The `loadBinaryFromServer()` catch handler previously populated the UI from the embedded demo function bundle and emitted an `INDEXED ... FUNCTIONS` success status when the analysis request failed.

**Impact:** Network errors, server errors, invalid paths, and failed analysis could be hidden behind fabricated successful-looking results.

**Remediation in this branch:** Validate HTTP status and response shape, clear target-derived state on failure, emit a visible failure status, and write the failure to the workbench console. No fallback analysis is substituted.

### WF-003 — Analysis actions silently targeted `/bin/ls`

Ten browser actions used `/bin/ls` when neither `appData.binaryPath` nor `appData.currentBinaryPath` was set.

**Impact:** An operator could trigger a query, audit, pipeline, or other action against an unintended host binary rather than the binary visible in the workspace.

**Remediation in this branch:** These actions now require an explicitly loaded target and stop with a visible precondition message if none exists.

## Verification added

`tests/test_workbench_truthful_loading.py` adds source-contract regression tests for:

- empty initial target state;
- no demo-data hydration during startup;
- no fake-success fallback after a load failure;
- explicit target requirements for analysis actions.

These tests have been added but have **not yet been executed in a clean repository environment**. Passing tests must not be claimed until CI or a local test run confirms them.

## Remaining audit work

1. Trace each visible control through its browser handler, HTTP endpoint, backend call, and response rendering.
2. Replace simulated debugger output with an explicit simulated/live backend indicator; never label simulated stepping as live debugging.
3. Verify upload-to-load handoff, project save/load, symbol/comment persistence, and cloud sync end to end.
4. Verify function selection synchronizes CFG, disassembly, decompiler, IR, and hex views for the same function/address.
5. Verify the investigation planner, HIL approval, stage execution, and job polling as a single operator workflow.
6. Reconcile version strings across package metadata, README, GUI title, and `/api/status`.
7. Add browser-level tests for actual interactions, not only HTML-template string assertions.

## Safety and evidence rules

- Binary-derived text and metadata remain untrusted input.
- Simulated, heuristic, adapter-backed, and externally verified results must be labeled distinctly.
- Dynamic execution and artifact modification must remain behind the existing authorization and HIL boundaries.
- A UI action is not complete merely because an HTTP request returned `200`; the expected state change and persisted result must be verified.

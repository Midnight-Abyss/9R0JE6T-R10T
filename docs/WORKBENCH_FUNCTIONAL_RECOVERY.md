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


### WF-004 — Analysis actions substituted fabricated reports on network failure

The CPU emulation, micro-visor, CWE audit, YARA generation, and native Rust UI handlers previously caught request failures and wrote hard-coded example output into the console. The output could be mistaken for a result produced from the selected binary.

**Remediation in this branch:** These actions now use a shared HTTP/JSON response validator and surface failures explicitly. They require a loaded target and no longer synthesize successful-looking reports.

### WF-005 — Function navigation could display an embedded demo bundle

Function selection previously applied an embedded client-side bundle before requesting the selected function from the server. When no target was loaded, it could synthesize a bundle from embedded sample bytes.

**Remediation in this branch:** Function navigation now requires a loaded target, waits for the server response, updates the synchronized panes from that response, and reports failures without retaining a demo result.

### WF-006 — Patch UI reported a local visual mutation as an applied binary patch

The patch dialog previously changed the browser's disassembly model immediately, logged “LIVE BINARY PATCH APPLIED”, and then attempted an unauthenticated background POST whose failure was silently ignored.

**Impact:** The UI could imply that the on-disk artifact had been modified when no server-side patch had occurred.

**Remediation in this branch:** The dialog no longer mutates local disassembly. It requires a bearer token and single-use HIL grant, submits the operation to the server, and reloads the artifact only after a successful server response. Server-side authorization, scope, hash, and grant validation remain authoritative.

### WF-007 — Inspector displayed fabricated sample bytes for unmapped addresses

The inspector substituted a fixed byte sequence, a .text section label, and a push r15 instruction when no matching instruction existed.

**Remediation in this branch:** Empty/unknown values are shown until the server inspection response supplies actual evidence.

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

## Phase 1 — Investigation evidence integrity

**Branch:** `recovery/investigation-evidence-integrity`  
**Scope:** Investigation stages 5–8; evidence and finding semantics.

### Confirmed defects

- Stage 5 emitted a hard-coded dynamic execution plan, including unverified sandbox limits and host-isolation claims, without invoking a planner.
- Stage 6 converted an empty emulation result into a one-step normal completion and marked every hypothesis supported regardless of what the trace demonstrated.
- Stage 7 passed a fixed three-instruction trace to the taint engine, then reported clean sanitization and supported every hypothesis.
- Stage 8 emitted a synthetic `CWE-CLEAN` finding with `verified=true` whenever the heuristic scanner returned no candidates. Absence of heuristic matches is not proof that a binary is free of vulnerabilities.
- Heuristic findings used fallback CWE, severity, score, and address values that could be mistaken for target-derived metadata.

### Remediation

- Stage 5 now records planner integration as unavailable rather than inventing a plan or claiming isolation properties.
- Stage 6 records zero explored paths as an inconclusive result, does not invent a step count or return register value, and no longer promotes hypotheses without claim-specific validation.
- Stage 7 explicitly reports that binary-to-instruction-trace integration is unavailable; it does not feed fabricated instructions to the taint engine or claim sanitization.
- Stage 8 leaves the findings list empty when no heuristic candidates are emitted. It does not create a clean/verified finding.
- Heuristic finding metadata that the scanner did not supply remains unset instead of being filled with invented defaults.

### Regression coverage

`tests/test_investigation_evidence_integrity.py` adds tests for planner availability, removal of fabricated taint traces, empty emulation results, and the absence of synthetic clean findings.

These tests have been added but have **not been executed in a clean local environment or confirmed by CI**. Runtime validation remains outstanding.


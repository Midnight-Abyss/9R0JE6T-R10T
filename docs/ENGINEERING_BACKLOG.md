# 9R0JE6T-R10T Forensic Reverse-Engineering Platform — Engineering Backlog
**Document Version:** 1.0.0-verified  
**Author:** Principal Software Architect & Verification Lead  
**Date:** 2026-10-27  

---

## 1. Prioritization Framework

Items are prioritized according to the non-negotiable engineering principles:
1. **P0 (Security & Correctness Foundations):** Fail-closed authorization, memory safety, boundary enforcement, reproducible builds.
2. **P1 (Core Analytical Depth):** Control-flow graph fidelity, calling-convention recovery, SSA intermediate representation, whole-binary function indexing.
3. **P2 (Orchestration & Investigation Intelligence):** Bounded hypothesis planning, HIL gates, provenance tracking, capability scoring.
4. **P3 (Integration & Persistence):** Durable database persistence, Firebase emulator support, tool adapters (Ghidra, IDA, Rizin).
5. **P4 (Competitive Evaluation & Verification):** Ground-truth benchmarks against IDA Pro / Ghidra on benign ELF/PE fixtures.

---

## 2. Prioritized Epics & User Stories

### Epic 1: Security Hardening & Fail-Closed Boundaries (P0) — *IN PROGRESS / MILESTONE 1*
- [x] **RF-SEC-01 (ScopeLedger Overhaul):** Replace `allow_all=True` defaults with fail-closed canonical real-path validation and `ActionPermission` segregation.
  - *Acceptance Criteria:* `ScopeLedger()` with no arguments rejects all paths. Path traversal (`../`, null bytes) rejected. Symlinks resolving outside allowed root are rejected. Actions (`READ_HASH`, `STATIC_ANALYSIS`, `DYNAMIC_SANDBOX`) gated independently. Passing in `tests/test_security_regressions.py`.
- [x] **RF-SEC-02 (Firebase Authentication Hardening):** Guard mock fallback behind `MORROW_ENV=development`.
  - *Acceptance Criteria:* In production mode, missing `Authorization` header returns `None` (401); unsigned JWTs are rejected; expired tokens (`exp < now`) are rejected.
- [ ] **RF-SEC-03 (Seccomp & Cgroups Container Sandbox):** Containerize dynamic analysis with Linux `seccomp-bpf` syscall filters and cgroups memory limits (256 MB max).
  - *Acceptance Criteria:* Dynamic binary cannot execute network syscalls or open paths outside ephemeral container mount.

### Epic 2: Build Integrity & Native Linkage (P0)
- [x] **RF-BLD-01 (Standalone Native Binary Linkage):** Ensure `morrow-native` compiles cleanly from `standalone_cli.c` with `c_fallback_bridge.c` and exports all required subcommands.
  - *Acceptance Criteria:* Subcommands `doctor`, `die-scan`, `rr-timetravel`, `qbdi-drcov`, and `omni-audit` execute with exit status 0 and output valid JSON.
- [ ] **RF-BLD-02 (Deterministic Build Cache & ABI Fingerprinting):** Compute compiler and source hash fingerprints before native library load.
  - *Acceptance Criteria:* Stale or mismatched `.so` binaries are rejected with explicit rebuild prompt.

### Epic 3: Core RE Decompilation & Intermediate Representation (P1)
- [x] **RF-DEC-01 (Ghidra P-Code SSA Lifting):** Safe Rust implementation of Cytron SSA form with dominance frontiers and constant propagation.
  - *Acceptance Criteria:* P-Code decompiler outputs simplified C pseudocode in <3 ms.
- [ ] **RF-DEC-02 (Advanced Control Flow Structuring):** Implement Noam Chomsky / Tarjan dominator tree loop and `switch-case` structuring.
  - *Acceptance Criteria:* Irreducible CFGs decomposed into structured dispatchers without infinite loops.

### Epic 4: Investigation Intelligence & Bounded Planning (P2)
- [x] **RF-INT-01 (Zero-Copy Intent Classification):** Safe Rust FFI token classifier and Python specification compiler for 8 investigation objectives.
  - *Acceptance Criteria:* Compiles operator prompt to bounded DAG plan with time and step limits in <0.3 ms.
- [x] **RF-INT-02 (Human-in-the-Loop Safety Gate):** Enforcement callback for consequential actions (dynamic execution, patch application).
  - *Acceptance Criteria:* Autonomous bypass strictly blocked; prompts for operator signature and records audit entry.

### Epic 5: Empirical Benchmarking & Competitive Evaluation (P4)
- [x] **RF-BMK-01 (Empirical Baseline Specification):** Comprehensive evaluation framework across 6 dimensions with documented reference fixtures (`/bin/ls`, synthetic PE32+, Juliet test suite).
  - *Acceptance Criteria:* Published in `docs/BENCHMARK_METHODOLOGY.md` with measured microbenchmark table.
- [x] **RF-BMK-02 (Automated Benchmark Harness):** morrow benchmark emits machine-readable JSON for first invocation and repeated static investigation runs, with raw timings, summary statistics, command outcomes, target hash, and environment metadata. OS page-cache state is explicitly uncontrolled; this is not claimed as a true cold/warm cache experiment.

## Capability closure programme

The priority-ranked gap map, easiest-to-hardest ordering within each priority group, adaptive workflow, delivery gates, and rolling implementation queue are maintained in [ROADMAP_CAPABILITY_CLOSURE.md](ROADMAP_CAPABILITY_CLOSURE.md). The queue is dependency-aware rather than waterfall: close the active recovery slice, then interleave independent measurement, semantic-analysis, learning, and usability increments when their boundaries are clean.

## Morrow autonomous-runtime closure and roadmap execution (2026-12)

### Implemented in the runtime-closure increment
- Added a local SQLite/WAL session journal with versioned checkpoints, bounded
  listing, checkpoint SHA-256 verification, and append-only hash-chained events.
- The unified controller persists scope binding, planning, runtime start, and
  terminal state. Its load-session and list-sessions APIs expose verified local
  history.
- Runtime reports distinguish capability availability from per-run execution
  status. Catalog-only entries remain implemented-but-unwired; policy-rejected
  operations are blocked-by-policy; skipped commands are not-run; failed
  commands are failed.
- Dynamic intent is reported as blocked by the unified static-only policy. It
  never grants authorization.
- Integrity-verified command outcomes are recorded in the existing local
  learning trial ledger, allowing cross-binary strategy effectiveness data to
  accumulate without network access.

### Checkpoint schema and resume-binding hardening
- Schema-v2 session writes require an explicit embedded schema version matching
  the SQLite row version. Schema-v1 history remains readable; unbound legacy
  sessions are not eligible for resume.
- Checkpoint serialization and restoration reject non-finite JSON, malformed
  schema metadata, oversized payloads, and digest/type mismatches. Event-chain
  verification fails closed on malformed or non-finite event JSON.
- Resume requires the same normalized intent, command-capability digest,
  static-only execution policy, target identity, tenant, and allowed-root scope.
  The command registry and executable callables are rebuilt rather than
  deserialized from persisted state.
- Focused restart, schema compatibility, tampering, and binding tests cover the
  persistence seam. Every dispatch now records a durable command-intent event
  before invoking the runner; its result checkpoint is committed before the
  outcome event closes that intent.
- On restart, the reconciler closes intents already represented in the result
  checkpoint, permits repetition only when the current descriptor and explicit
  safe_repeat_read_only policy match, and persists an uncertain state for
  unclassified/changed commands instead of blindly retrying them. The replay
  classification is included in the capability digest.
- Exactly-once execution and forced mid-command cancellation are not claimed.
  Unclassified command outcomes require manual reconciliation.

### Remaining roadmap work (not represented as completed)
- Safe continuation is implemented at command boundaries: AnalysisState
  checkpoints are schema-validated, target-path/hash/size bound, and restored
  without deserializing command runners. The orchestrator resumes only commands
  not already completed. A crash during a synchronous command can cause that
  read-only command to be repeated; command-level exactly-once execution is not
  claimed.
- Per-command hard cancellation requires process isolation or a cooperative
  cancellation API in every adapter. Current synchronous in-process runners
  remain bounded only between commands.
- Full adapter coverage for catalog entries, advanced ARM64 lifting,
  integrated taint/vulnerability paths, decompiler reconstruction, calibrated
  learning promotion, and a unified desktop evidence workbench remain open.
- Legacy HIL-controlled execution and the unified static-only controller are
  separate product paths; no policy relaxation is implied by this roadmap.


### Autonomous command-failure isolation
- Failed static commands are quarantined in the checkpoint and are not retried
  blindly. Their missing output facts naturally block dependent commands.
- Independent commands continue, preserving useful partial evidence.
- A configurable bounded failure budget (default 3, allowed 1–10) stops the
  investigation after repeated command failures. The report records the budget,
  count, stop reason, and no-blind-retry policy.
- A run with both successful and failed commands is reported as partial rather
  than failed, so the partial evidence remains usable and resumable.


### Static taint runtime integration
- Wired the existing UIL taint tracker into the unified command planner after
  function recovery and before evidence-graph construction.
- The adapter emits CWE-tagged heuristic candidates and parameter summaries,
  and the evidence graph preserves source/candidate/sink provenance.
- Current flow is linear and bounded, not CFG/path-sensitive. Candidate output
  is not a confirmed vulnerability. Next work: CFG state joins, richer memory
  alias semantics, and corpus-backed precision/recall measurement.


### Unified Datalog VSA runtime integration
- [x] Wired DatalogVSAEngine into the dependency-driven investigation planner after deep function analysis.
- [x] Added a dependent structural cross-check against recovered function entries, CFG block starts, instruction addresses, and executable section ranges; all matches remain candidate-only.
- [x] Added bounded x64 per-function analysis (12 functions / 50,000 instructions) with register-derived indirect call/jump candidates, fixed-point points-to telemetry, and explicit unresolved-transfer reporting.
- [x] Connected candidate targets to the evidence graph, query results, context packet, and ranked investigation queue with source-instruction provenance and authoritative_cfg_edge=false; no VSA output mutates recovered CFG blocks, verified calls, or function boundaries.
- [x] Added a deterministic compiled x86-64 ELF fixture to validate register-indirect call recovery end-to-end; its executable is compiled and statically parsed but never launched.
- [x] Removed speculative defaults for unknown index registers; missing table contents and unresolved memory loads no longer masquerade as code pointers. Unknown register writes and call-clobbered registers invalidate stale abstract values.
- [x] Enforced complete-set enumeration budgets; large value sets become unresolved instead of silently truncating targets.
- [x] Invalidated partial-width register facts, unsafe 32-bit projections/wraparound, and stale values across unresolved indexed-memory writes. Register-indirect branches use register values directly; they are not treated as implicit memory dereferences.
- [x] Add CFG-aware VSA register-state joins with bounded worklist iteration, conservative loop widening, branch-join and loop regression tests, and static real-ELF integration. Candidate targets remain non-authoritative.
- [x] Add bounded ELF64 little-endian x86-64 immutable pointer-table extraction from allocated read-only and PT_GNU_RELRO sections, with supported static relocation resolution and all-or-nothing budget behavior. Candidates remain non-authoritative.
- [ ] Extend immutable table extraction to PE/Mach-O and 32-bit relative-offset tables; add exact target-set oracle precision/recall.
- [ ] Expand architecture-specific semantic coverage and measure indirect-target precision/recall on an oracle-backed multi-binary corpus.


### RIP-relative global memory identity
- [x] Resolve x64 RIP-relative effective addresses using the exact instruction VA, signed displacement, and encoded instruction length; missing size evidence remains unresolved.
- [x] Propagate same-basic-block LEA/copy/add/sub pointer facts for stack-frame and global memory regions, with full-width register checks.
- [x] Feed resolved RIP-relative accesses into existing byte-level CFG may/must reaching definitions, overlap aliases, and stack/global layout observations without reading runtime memory or applying loader relocations.
- [x] Added a deterministic compiled ELF fixture where a RIP-relative global store must-reaches a later RIP-relative load; the generated executable is compiled and statically analyzed but never launched.
- [x] Add must-alias CFG joins for pointer facts, retaining an alias only when all available predecessor outputs agree on the exact register, region, and offset; loops use a bounded worklist and discard facts on non-convergence.
- [x] Add bounded interprocedural memory-effect summaries: global may-read/write propagation over recovered direct calls, recursive fixed-point handling, stack-frame-local effects, and explicit unknown external/indirect callees. Evidence graph integration is enabled; VSA candidates remain non-authoritative.
- [x] Add evidence-backed CFG stack-delta analysis for x86/x64 and normalize RSP/ESP-relative memory accesses only when all available predecessor paths agree; dynamic allocation, alignment masks, malformed CFGs, and divergent joins fail closed.
- [x] Annotate ELF64 x86-64 GLOB_DAT/JUMP_SLOT GOT slots and PLT indirect memory reads with symbol, relocation, section, and GNU_RELRO coverage metadata; keep runtime values loader-dependent.
- [x] Parse PT_DYNAMIC DT_BIND_NOW, DT_FLAGS/DF_BIND_NOW, and DT_FLAGS_1/DF_1_NOW; classify eager versus lazy-binding-possible policy and report GNU_RELRO slot coverage without inferring runtime pointer values.
- [x] Add GOTPCREL/GOTPCRELX instruction-relocation-to-slot mapping with byte-validated x86-64 displacement fields and candidate-only slot correlation.\n- [ ] Add runtime symbol-interposition semantics, x86 16-bit address-size override, and heap-object identity/lifetimes.

### Cooperative cancellation and deadline checkpoints
- [x] Expose a cancellation callback through the unified controller and investigation runtime.
- [x] Check cancellation/deadline state between commands and inside function-analysis, VSA, and taint stream loops.
- [x] Persist a cancelled command result without publishing partial facts or marking the command completed/failed; a later run can safely replay the command from its start.
- [x] Report cooperative cancellation and its limitations in runtime resource-budget metadata.
- [ ] Extend cancellation checkpoints into memory-dataflow fixed-point loops and long parser operations.
- [ ] Add per-command resource accounting and process isolation for synchronous/native adapters; hard cancellation is not currently guaranteed.


### Per-command resource accounting (initial slice)
- [x] Record per-command wall time, serialized output bytes, produced-fact count, and recovered instruction count.
- [x] Persist command resource metrics in schema-compatible analysis checkpoints.
- [x] Enforce a configurable per-command serialized fact-output budget (16 MiB default; maximum 32 MiB) before publishing facts into shared state.
- [x] Surface per-command metrics and aggregate output-byte totals in investigation reports.
- [x] Add a configurable per-command CPU-time budget with cooperative cancellation and persisted CPU metrics.
- [ ] Add peak-memory, parser-recursion, and per-capability budgets.
- [ ] Isolate synchronous/native parsers and adapters in bounded workers for hard resource enforcement.


### ELF x86-64 GOTPCREL relocation-to-instruction correlation
- [x] Correlate R_X86_64_GOTPCREL, R_X86_64_GOTPCRELX, and R_X86_64_REX_GOTPCRELX relocation records with decoded RIP-relative instruction spans.
- [x] Validate the four-byte relocation field against the decoded signed RIP displacement before attaching evidence to an instruction.
- [x] Preserve relocation type, symbol identity, addend, field offset/width, and displacement evidence in unified function-analysis records.
- [x] Correlate a GOT memory access with same-symbol dynamic GOT slot candidates only when its computed effective address matches the candidate slot.
- [x] Keep candidate correlation separate from authoritative runtime pointer resolution; do not infer interposed symbol values.
- [ ] Extend relocation-aware instruction-field mapping to non-ELF formats and additional x86 relocation families.


### Memory-dataflow cancellation propagation
- [x] Thread the investigation cancellation callback into memory-dataflow analysis.
- [x] Check cancellation during CFG reachability, pointer-fact propagation, memory scans, and may/must reaching-definition fixed points.
- [x] Verify cancellation aborts the analysis rather than returning partial memory facts.
- [ ] Add cancellation checkpoints to long binary parsing and native decoder/adapter boundaries.


### Unified runtime health and recovery diagnostics
- [x] Emit a versioned runtime-health object in investigation reports.
- [x] Distinguish healthy, degraded, blocked, interrupted, incomplete, and target-integrity-violation states.
- [x] Include stable diagnostic codes, severity, command outcome counts, stop reason, and a cautious recovery posture.
- [x] Explicitly avoid claiming checkpoint resumability from standalone runtime reports.
- [ ] Correlate controller session-store integrity and unresolved command-intent state into a session-level health endpoint/report.


### CFG taint pointer-alias propagation (initial slice)
- [x] Track simple constant pointer identities rooted in frame, stack, or instruction-pointer registers through UIL LEA/ADD/SUB.
- [x] Preserve pointer identity through register copies and use it to canonicalize memory loads/stores.
- [x] Must-join pointer aliases at CFG merges; discard aliases that differ across incoming paths.
- [x] Invalidate caller-saved pointer aliases at call boundaries for the selected ABI.
- [x] Add branch-join, disagreement, register-copy, and caller-clobber tests.
- [ ] Extend to heap allocation identities, indexed/field aliases, and interprocedural pointer summaries.
- [ ] Add path predicate feasibility and ground-truth precision/recall evaluation.


### Function discovery and recursive-disassembly cancellation
- [x] Accept a cooperative cancellation callback in recursive descent disassembly.
- [x] Check cancellation between worklist entries and individual decoded instructions.
- [x] Propagate cancellation through function discovery and per-function analysis from the unified runtime.
- [x] Verify cancellation interrupts a long instruction stream without returning a partial decode as complete.
- [x] Add checkpoints inside ELF program-header, dynamic-entry, section-header, symbol, relocation, and PLT parsing loops plus normalized section mapping.\n- [ ] Add cancellation-aware chunked target-file reads and process isolation for parsers/adapters.
- [ ] Use isolated workers for hard cancellation of native decoders and synchronous adapters.


### Session-level health and recovery posture
- [x] Verify the persisted event chain after the terminal session checkpoint.
- [x] Report unresolved and uncertain command-intent counts and identifiers.
- [x] Distinguish session resume eligibility from command replay authorization.
- [x] Add controller tests for completed and partial sessions with verified chains.
- [ ] Add adversarial tests for tampered chains and unresolved uncertain intents in the final report path.


### Binary-indexer constructor cancellation
- [x] Accept a validated cooperative cancellation callback in the binary indexer constructor.
- [x] Check cancellation during ELF program headers, PT_DYNAMIC entries, section headers/names, symbol tables, relocation entries, and PLT scanning.
- [x] Check cancellation while processing normalized section metadata for non-ELF inputs.
- [x] Propagate the investigation callback through function indexing, deep analysis, and immutable-memory-table extraction.
- [x] Verify cancellation escapes parser error handling and does not return a partially initialized indexer.
- [ ] Make target-file reads chunked and cancellable; add hard resource limits via isolated parser workers.


### ELF parser-constructor cancellation checkpoints
- [x] Accept a cancellation callback in WholeBinaryFunctionIndexer construction.
- [x] Check cancellation while mapping normalized sections and parsing ELF program headers, dynamic entries, section headers, symbols, relocations, and PLT sections.
- [x] Propagate the callback from indexing, deep function analysis, and immutable-memory-table analysis commands.
- [x] Add cancellation tests for ELF table parsing and normalized section mapping.
- [ ] Extend equivalent checkpoints to any future PE/Mach-O native table parsers and long third-party adapter operations.


### CFG dominator, postdominator, loop, and switch structure
- [x] Compute reachable-block dominator and immediate-dominator facts with bounded block count.
- [x] Compute postdominators only for blocks that can reach represented CFG exits.
- [x] Recover natural loops from dominance-backed backedges, including latches and exit edges.
- [x] Emit conservative switch candidates from three-or-more-way dispatches with a common postdominator.
- [x] Integrate per-function structure reports into deep static analysis and propagate cancellation checkpoints.
- [x] Test diamonds, loops, switch joins, unreachable/non-terminating blocks, duplicate nodes, size limits, and cancellation.
- [ ] Add irreducible SCC structuring, nested-loop hierarchy, and exception-aware postdominator semantics.


### Per-command cooperative CPU budget
- [x] Measure process CPU time around each analysis command and persist the metric in command results.
- [x] Enforce a configurable per-command CPU budget at cooperative checkpoints (120 seconds default; 0.1–600 seconds accepted).
- [x] Prevent cancelled/budget-exhausted commands from publishing facts and expose a stable interrupted diagnostic.
- [x] Propagate the CPU budget through runtime, controller, and resume APIs.
- [ ] Add portable peak-memory observations and per-command memory budgets.
- [ ] Add parser recursion/work-unit limits and process isolation for non-cooperative operations.


### Cooperative per-command CPU-time budget
- [x] Add a configurable CPU-time ceiling (default 120 seconds, bounded configuration range 0.1–600 seconds).
- [x] Check the budget through the existing cooperative cancellation checkpoints.
- [x] Record per-command CPU milliseconds and configured budget in checkpointed resource metrics.
- [x] Surface CPU totals/peak and a stable runtime-health diagnostic when the budget stops a command.
- [x] Test CPU-budget cancellation, no partial fact publication, and invalid limits at orchestrator/runtime layers.
- [ ] Enforce hard CPU limits for uncooperative native code and child processes using isolated workers.


### Deterministic binary parser work budgets
- [x] Cap ELF program headers, section headers, aggregate symbol entries, and aggregate relocation entries.
- [x] Cap PT_DYNAMIC entries, PLT scan bytes, and normalized non-ELF section metadata.
- [x] On budget exhaustion, discard partial address/symbol/relocation indexes and return bounded_incomplete without fallback mapping.
- [x] Add fail-closed tests for each parser budget and normalized-section budget.
- [ ] Add portable peak-memory observations and process-isolated memory/CPU enforcement.


### Scaled-index array and element-size candidates
- [x] Parse simple base + signed index*scale + constant-displacement memory operands.
- [x] Preserve index register, sign, scale, access width, and constant displacement as separate evidence.
- [x] Emit array element-size/stride candidates only from explicit encoded scale factors.
- [x] Keep indexed field offsets unresolved and avoid asserting C array or element types.
- [x] Test positive/negative index direction, constant displacement, and width/scale agreement.
- [ ] Correlate candidates across functions and reconcile against debug-info/type-library oracles.


### Fail-closed ELF parser work budgets
- [x] Bound ELF program-header and section-header counts.
- [x] Bound aggregate symbol and relocation entry counts.
- [x] Bound PLT scan bytes and normalized section metadata counts.
- [x] On budget exhaustion, discard partial indexes and report bounded_incomplete rather than exposing a partial parse as complete.
- [x] Add tests for every parser budget and normalized-section budget exhaustion.
- [ ] Add bounded memory allocation/peak-memory controls and parser recursion budgets.


### PE32/PE32+ base-relocation metadata
- [x] Parse IMAGE_BASE_RELOCATION blocks and preserve relocation type, target RVA, preferred-base VA, width, and file-backed target offset.
- [x] Decode DIR64 and HIGHLOW original values for file-backed targets without applying fixups.
- [x] Preserve unsupported relocation types and machine-dependent type-5 ambiguity rather than guessing.
- [x] Enforce directory-byte, block-count, and entry-count budgets; malformed or over-budget directories publish no partial entry list.
- [x] Correct PE32 ImageBase extraction from OptionalHeader offset 28.
- [ ] Correlate PE relocation targets to decoded instruction fields and data references.
- [ ] Add Mach-O rebase/bind parsing and cross-format pointer-table semantics.

### Indexed-array stride candidates in type recovery
- [x] Preserve scaled index register, scale, sign, and constant displacement from explicit x86 memory operands.
- [x] Emit array-stride/element-size candidates only for architectural SIB scales 1, 2, 4, or 8.
- [x] Keep indexed field offsets unresolved and avoid asserting source-language element types.
- [x] Reject invalid scale 16 and retain a regression test.
- [ ] Reconcile candidates with debug-info oracles, memory widths, and cross-function layout constraints.


### PE parser cancellation propagation
- [x] Accept a cooperative cancellation callback in PEAnalyzer and validate its type.
- [x] Check cancellation while mapping RVAs, traversing PE sections/directories, and parsing import thunks, exports, TLS callbacks, and base-relocation blocks/entries.
- [x] Pass the unified investigation checkpoint through BinaryIntelEngine into PEAnalyzer and all orchestrator PE reconnaissance commands.
- [x] Verify cancellation propagates out of base-relocation parsing rather than returning partial metadata.
- [ ] Add cancellable chunked file reads and Mach-O parser checkpoints; native adapters still require worker isolation.


### Mach-O parser cancellation propagation
- [x] Accept and validate a cooperative cancellation callback in MachOAnalyzer.
- [x] Check cancellation while validating universal/fat headers and parsing individual architecture slices.
- [x] Propagate the callback into nested thin-slice analysis and check load-command, symbol-table, and code-signature loops.
- [x] Process the bounded entropy sample in 64 KiB chunks with cancellation checkpoints.
- [x] Add regression tests for thin parsing, fat-header inspection, entropy cancellation, and invalid callbacks.
- [ ] Add cancellable chunked target-file reads; synchronous native adapters still require worker isolation.

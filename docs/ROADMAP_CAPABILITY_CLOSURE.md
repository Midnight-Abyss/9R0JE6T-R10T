# Morrow Capability Closure Map and Adaptive Implementation Programme

**Status:** Active roadmap
**Baseline:** 00549622cf4e990e9e0a71f6bb4954211ee1332a (main); large-target file-backed snapshot is the active increment
**Operating model:** dependency-aware, evidence-gated, non-linear delivery
**Product constraint:** offline-first; static analysis by default; never execute an analysed target as an ordinary host process.

This document separates capability presence from operational maturity. A module, prototype, or catalog entry is not a delivered capability until it is integrated into the unified runtime, bounded, observable, tested against ground truth, and documented with an honest maturity label.

## 1. Reconnaissance and current baseline

### Established foundations
- PE and ELF parsing are mature; Mach-O support exists with documented dyld/shared-cache limitations.
- Native Rust/C and Python fallback paths exist, with CI coverage for native builds, clean package installation, and compiled PE/ELF/Mach-O fixtures.
- x86/x64 decoding, function indexing, CFG recovery, SSA/P-Code lifting, and C-like pseudocode generation exist at different maturity levels.
- Interprocedural evidence tracing, intra-procedural dataflow, stack analysis, memory may/must reaching definitions, and exact x64 RIP-relative global addressing exist.
- Static taint and Datalog VSA are integrated into the unified investigation planner. Both are bounded and heuristic; VSA candidates do not rewrite authoritative CFG edges.
- Evidence graph construction/querying, investigation ranking, bounded strategy execution, provenance, and cross-binary learning ledgers exist.
- Local SQLite/WAL session persistence, hash-chained events, schema-versioned checkpoints, target/scope binding, and command-boundary resume exist.
- Static-only policy, authorization boundaries, and HIL gates exist. The unified investigation controller remains static-only.

### Active worktree status
P0 durable command-intent recovery and checkpoint/resume hardening, parser fuzz qualification, and the priority backlog reconciliation are merged to main (including PR #45). The current large-target increment streams preflight hashes above the 256 MiB cache threshold and uses a cancellable, SHA-256-verified, read-only mmap backed by a private temporary-file snapshot. The full-file snapshot still incurs temporary-storage copying; true windowed/section-level parser APIs remain open.

The previously delivered recovery increment journals command intent before dispatch, persists result checkpoints before outcome events, fingerprints safe-repeat command descriptors, and reconciles pending intents on restart. It does not claim exactly-once execution. A command without a durable result may be repeated only if its current descriptor still matches an explicitly read-only safe-repeat policy; otherwise recovery blocks for reconciliation.

### Material gaps confirmed by repository documentation
- Cooperative cancellation is available at command, function-analysis, VSA, taint, ELF/PE/Mach-O parser, memory-dataflow, and large-target preflight/snapshot checkpoints; hard cancellation remains unavailable for synchronous in-process/native adapters and final integrity verification.
- VSA now has bounded CFG state joins and an ELF64 x86-64 immutable pointer-table slice; PE/Mach-O, 32-bit relative-offset tables, and branch feasibility remain open.
- Taint propagation is not yet path-sensitive and has limited alias-aware memory semantics.
- Memory analysis propagates bounded global may-read/write effects across recovered direct calls; RSP/ESP-relative accesses require converged CFG stack deltas; ELF64 GLOB_DAT/JUMP_SLOT GOT slots and PLT indirect reads carry symbol/relocation provenance; x64 67h EIP-relative addressing is resolved with exact instruction bytes. Runtime loader values, symbol interposition, PE relocation-to-instruction correlation, Mach-O rebase/bind semantics, heap lifetime identity, and escaped-pointer identity remain open.
- Architecture-specific lifting and semantic validation are uneven; ARM64 is a major expansion target.
- Advanced control-flow structuring and pseudocode semantic equivalence remain incomplete.
- Learning effectiveness needs oracle-backed calibration, drift/poisoning tests, and reproducible benchmark evidence.
- The first/repeated unified benchmark CLI is implemented; OS page-cache isolation remains uncontrolled and is explicitly disclosed.
- Several cataloged/external adapters remain implemented-but-unwired or dependent on separately installed tools.
- A unified analyst workbench is not yet the primary integrated surface for evidence, confidence, provenance, and review.

## 2. Priority groups

Priority is based on correctness, safety, product impact, and dependency leverage. Within each group, items are ordered easiest to hardest while preserving dependencies.

### P0 — Runtime integrity, recoverability, and bounded execution

| Order | Feature | Difficulty | Why it matters | Acceptance evidence |
|---|---|---:|---|---|
| 1 | Durable command-intent/outcome reconciliation | Easy–Medium | Prevents lost or ambiguous work after process failure. | Crash-window tests at intent, execution, checkpoint, and outcome boundaries; no unsafe replay. |
| 2 | Session recovery invariants and corruption handling | Medium | Makes resume trustworthy across restarts and schema changes. | Tamper, truncation, stale target, policy drift, tenant/root drift, and concurrent-writer tests. |
| 3 | Cooperative cancellation and deadlines | Medium | Partial: controller/runtime callback plus command, function-discovery, recursive-disassembly, ELF table parsing, VSA, taint, and memory-dataflow traversal/fixed-point checkpoints; cancelled commands publish no facts and remain replayable. | Cancellation propagation, checkpoint restoration, cancelled-command replay; binary-format constructor parsing and native adapters remain. |
| 4 | Per-command resource accounting and isolation | Medium–Hard | Partial: command wall time, cooperative CPU time, serialized output bytes, fact count and recovered instruction count are checkpointed; 120-second default CPU and 16 MiB output budgets are enforced at cooperative checkpoints. ELF parsing caps program headers (4,096), sections (8,192), symbol entries (1,000,000), relocation entries (1,000,000), dynamic entries (8,192), PLT scan bytes (32 MiB), and normalized metadata sections (8,192); exhaustion discards partial indexes. | Peak-memory, per-capability budgets, and process isolation remain. |
| 5 | Unified runtime health and recovery diagnostics | Medium | Distinguishes blocked, failed, partial, uncertain, and resumable work. | Machine-readable status contract and recovery matrix tests. |

**Cancellation implementation status:** the unified controller/runtime accepts a cancellation callback. The orchestrator checks it at command boundaries and selected function-analysis, VSA, and taint loops. A cancelled command records a durable CANCELLED result, publishes no facts, and remains eligible for a fresh replay. Memory-dataflow CFG traversal and may/must/pointer fixed-point loops, function discovery, and recursive disassembly now call the same cooperative checkpoint. ELF program/section/symbol/relocation loops and normalized section mapping now check cancellation; remaining non-ELF parser paths and synchronous native adapters still need dedicated boundaries or worker/process isolation.

**ELF parser work-budget implementation status:** ELF parsing now bounds program headers, section headers, aggregate symbol entries, aggregate relocation entries, PT_DYNAMIC entries, and total PLT scan bytes. Normalized section metadata is also capped. Exceeding a table/work budget marks parsing bounded_incomplete, discards partial address/symbol/relocation indexes, and prevents fallback mappings from making incomplete data appear authoritative. These are deterministic work-count limits; they do not replace memory isolation.

**Command CPU-budget implementation status:** the orchestrator measures process CPU time per command and checks a configurable CPU budget (120 seconds by default, bounded to 0.1–600 seconds) at existing cooperative checkpoints. Isolated worker wall deadlines now reject NaN, positive/negative infinity, booleans, non-numeric values, non-positive values and values above one hour before spawning a child. A budget-exhausted command is cancelled without publishing facts, is reported as interrupted with a stable diagnostic, and can be replayed from its start. This is cooperative enforcement: a command or native call that never reaches a checkpoint cannot be forcibly stopped. CPU time is process CPU consumed during the command window, not a per-thread profiler.

**Runtime health diagnostics implementation status:** investigation reports expose a versioned runtime_health object with target-integrity state, command outcome counts, stable diagnostic codes/severity, stop reason, and a recovery posture. The report explicitly does not claim a resumable checkpoint exists unless the controller has persisted and validated a session.

**Resource accounting implementation status:** each command result records wall time, serialized output size, produced-fact count, and recovered instruction count. The orchestrator rejects command fact payloads exceeding the configured output budget (16 MiB by default) before publishing them into shared analysis state. Metrics survive checkpoint restoration and are included in runtime reports. A configurable 120-second default per-command CPU-time budget is also checked cooperatively at analysis checkpoints and reported in metrics. ELF parser work is additionally bounded by explicit program-header, section, symbol-entry, relocation-entry, PLT scan-byte, and normalized-section limits; budget exhaustion clears partial indexes and reports bounded_incomplete. This is not a hard CPU/memory sandbox: code that does not reach a checkpoint and child-process CPU are not forcibly constrained.

**P0 policy:** Do not introduce target execution into the static-only runtime. Isolation may improve parsers, adapters, and optional analysis workers without relaxing that policy.

### P1 — Core semantic correctness and analysis depth

| Order | Feature | Difficulty | Why it matters | Acceptance evidence |
|---|---|---:|---|---|
| 1 | CFG-aware VSA abstract-state joins | Medium | Recovers register values across branches and loops. | Implemented with branch/loop, budget, and static real-ELF integration checks; candidates remain heuristic. |
| 2 | Relocation-aware immutable executable-data and jump-table extraction | Medium–Hard | Resolves indirect branches without guessing addresses. | Partial: ELF64 x86-64 read-only/verified RELRO 8-byte pointer slots and supported relocations implemented; PE/Mach-O, 32-bit relative-offset tables, and full oracle precision/recall remain. |
| 3 | Interprocedural memory-effect summaries | Medium–Hard | Carries global may-read/write effects across recovered direct calls. | Implemented with compiled call/return fixture, recursive fixpoint, stack-local separation, unknown-call invalidation, and evidence-graph edges; heap and indirect-call propagation remain open. |
| 4 | Evidence-backed CFG stack-delta / RSP normalization | Medium | Resolves stack-pointer-relative memory locations across prologues, joins, and loops. | Implemented with x86/x64 transfer rules, compiled ELF stack-frame fixture, identical/divergent joins, dynamic-allocation invalidation, and fail-closed CFG budgets. |
| 5 | ELF/PE relocation identity and loader semantics | Medium–Hard | Names relocation sites and preserves loader-dependent pointer semantics. | Partial: ELF GLOB_DAT/JUMP_SLOT, GOTPCREL/GOTPCRELX instruction-field mapping, PT_DYNAMIC eager/lazy policy, GNU_RELRO coverage, and PE32/PE32+ base-relocation blocks are integrated; runtime values, symbol interposition, PE relocation-to-instruction mapping, and Mach-O rebase/bind remain open. |
| 6 | CFG/path-sensitive taint with alias-aware memory state | Hard | Reduces false positives and recovers real multi-block source-to-sink flows. | Juliet and custom ground-truth corpus with precision/recall. |
| 7 | Indirect call/jump and exception-edge recovery | Hard | Improves call graph and control-flow completeness. | Relocation-backed targets, unwind metadata, exception tables, tail calls. |
| 8 | Architecture semantic expansion, AArch64 first | Very Hard | Makes non-x86 analysis substantive rather than adapter-dependent. | Decoder/lifter differential tests, ABI fixtures, real compiled binaries. |

### P2 — Reverse-engineering reconstruction and analyst-grade semantics

| Order | Feature | Difficulty | Why it matters | Acceptance evidence |
|---|---|---:|---|---|
| 1 | Dominator/post-dominator and loop/switch structuring | Medium | Partial: exact dominator/postdominator facts, immediate trees, natural-loop backedges/latches/exits, and common-postdominator switch candidates are emitted per function. | Diamond, loop, switch, unreachable, non-terminating, irreducible SCC, nested-loop, and exception fixtures. |
| 2 | Type and object-layout recovery | Medium–Hard | Partial: stack/object field candidates and scaled-index array stride candidates are emitted with evidence and no source-type assertions. | Debug-info oracle, layout consistency, evidence provenance, cross-function reconciliation. |
| 3 | String/import/API semantic correlation | Medium | Connects low-level instructions to program intent. | Cross-platform import and wrapper fixtures; explainable confidence. |
| 4 | Interprocedural data/control summaries | Hard | Builds whole-program understanding beyond isolated functions. | Context-sensitive call graph and recursive SCC fixtures. |
| 5 | Decompiler semantic equivalence and structured output | Very Hard | Moves pseudocode from readable approximation toward dependable reconstruction. | Translation validation where possible, CFG/dataflow equivalence, differential comparison. |

### P3 — Learning, evaluation, and autonomous improvement

| Order | Feature | Difficulty | Why it matters | Acceptance evidence |
|---|---|---:|---|---|
| 1 | Reproducible benchmark CLI and baseline corpus | Easy–Medium | Establishes objective performance and correctness tracking. | Cold/warm JSON output, stable fixture hashes, CI artifact. |
| 2 | Oracle-backed precision/recall evaluation | Medium | Measures whether new analysis is actually better. | Ground-truth labels for CFG, VSA, taint, function recovery, and types. |
| 3 | Calibrated confidence and evidence-quality model | Medium–Hard | Prevents heuristic candidates appearing confirmed. | Reliability curves, calibration error, confidence regression tests. |
| 4 | Learning promotion, rollback, and drift controls | Hard | Allows offline improvement without poisoning the strategy store. | Shadow evaluation, holdout corpus, rollback, provenance and reproducibility. |
| 5 | Cross-binary strategy selection and budget allocation | Hard | Learns which analyses help for which binary families. | Held-out binaries, controlled baselines, no train/evaluation leakage. |

### P4 — Product integration, usability, and optional ecosystem

| Order | Feature | Difficulty | Why it matters | Acceptance evidence |
|---|---|---:|---|---|
| 1 | Unified CLI status, inspect, resume, and benchmark commands | Easy–Medium | Makes the runtime operable without internal Python APIs. | CLI contract tests and documented examples. |
| 2 | Evidence dossier/report export with provenance | Medium | Makes analysis reproducible and reviewable. | Deterministic JSON/SARIF-like export, evidence links, confidence and limitations. |
| 3 | Analyst workbench for graph, CFG, disassembly, and evidence navigation | Hard | Provides a usable review surface over existing engines. | End-to-end workflows on real fixtures; no fabricated findings. |
| 4 | Optional Ghidra/IDA/Rizin adapters | Medium–Hard | Adds independent differential evidence and interoperability. | Version-pinned adapter tests; absence reported honestly. |
| 5 | Cross-platform packaging and developer experience | Medium–Hard | Makes offline installation reliable on Windows, Linux, and macOS. | Clean-machine install matrix, native fallback, reproducible artifacts. |

## 3. Difficulty bands

- **Easy:** bounded local change, narrow API, existing test seam; usually one increment.
- **Medium:** multiple modules or new state contracts; focused integration tests required.
- **Hard:** cross-function, cross-architecture, concurrency, or ground-truth work; split into independently shippable vertical slices.
- **Very hard:** broad semantic reconstruction or architecture implementation; deliver a useful subset early and expand with oracle-backed increments.

Difficulty is an estimate, not a reason to defer a high-priority feature.

## 4. Non-absolute execution workflow

This is not a rigid P0-then-P4 waterfall.

1. Keep one integrity lane active. Finish and verify the current checkpoint/recovery increment before layering more persistence changes onto it.
2. Select the next smallest high-value vertical slice. Prefer a feature that can be implemented, tested, integrated, and documented without waiting on unrelated work.
3. Respect hard dependencies, not phase labels. CFG-aware VSA can proceed independently of the workbench; relocation handling should precede authoritative jump-table claims.
4. Work in parallel only across clean boundaries. Avoid simultaneous changes to the same state schema, planner contract, or shared IR.
5. Integrate immediately. Do not accumulate isolated modules. Every slice must be registered in the runtime or explicitly labeled standalone/unwired.
6. Use evidence-based maturity. Unit tests alone do not justify verified status; require compiled fixtures and independent oracle/differential evidence appropriate to the claim.
7. Use a continuous quality loop: mstack-verify for test evidence, mstack-prove-test for regression proof, mstack-review for change review, mstack-secure for scoped security checks, and gstack QA/review for independent challenge. These are guidance tools, not replacements for actual CI.
8. Preserve the static-only contract. Never launch target binaries to make a test pass. Compile fixtures, inspect them, and analyse them statically.
9. Commit coherent increments. Preserve unrelated worktree files; stage explicit paths; push only after local gates pass; verify hosted CI before claiming completion.
10. Reorder dynamically. If a bug, dependency, or high-impact opportunity appears, update this map and move to it. Do not continue a phase merely because it is next in a numbered list.

## 5. Delivery loop and release gates

Every vertical slice follows:

**Recon → contract → implementation → focused regression → integration → full relevant gate → adversarial review → documentation → commit/push → hosted CI → next slice.**

A slice is complete only when its contract is explicit; budgets and failure behavior are bounded; uncertainty is represented honestly; focused and integration tests pass; compiled fixtures are used when machine-code semantics change; docs and maturity are updated; unrelated work is preserved; and commit/CI status is recorded.

A failed gate triggers a repair loop for that slice. It does not restart the entire roadmap.

## 6. Immediate execution queue

This is an adaptive queue, not a serial checklist:

1. [x] Finish durable command-intent recovery and resume hardening; full local Python/Rust/package gates passed and the increment was pushed as d9e2324. All three hosted workflows passed.
2. [x] Implement the unified static benchmark CLI. It reports first/repeated runs and explicitly labels OS page-cache state uncontrolled; the installed console entry point was smoke-tested against a real ELF without executing it.
3. [x] Implement CFG-aware VSA joins with explicit merge rules, loop convergence budgets, compiled branch/loop fixtures, and a real-ELF unified-runtime check.
4. [x] Implement the first relocation-aware immutable table slice for ELF64 x86-64; PE/Mach-O and relative-offset tables remain open.
5. [x] Add interprocedural memory-effect summaries and integrate them into call-flow evidence.
6. [x] Add evidence-backed CFG stack-delta/RSP normalization; divergent joins and dynamic stack changes remain unresolved.
7. [x] Add the first ELF64 GLOB_DAT/JUMP_SLOT GOT-slot and PLT-indirect-read annotation slice; lazy/full-RELRO fixtures pass and runtime loader values remain unknown.
8. [ ] Add cross-format relocation semantics: PE relocation-to-instruction mapping and Mach-O rebase/bind records; retain runtime symbol interposition as unknown unless loader evidence exists.
9. Upgrade taint to CFG/path-sensitive joins and memory alias semantics, then measure against a ground-truth corpus.
10. Expand AArch64 semantic coverage and indirect-transfer/exception recovery in independent slices.
11. Improve decompiler structuring, type/object recovery, and semantic validation.
12. Add learning calibration/promotion controls and the analyst workbench once the evidence model is stable.

Small independent P3/P4 improvements may be interleaved when they unblock measurement or usability without destabilising P0/P1 work.

## 7. Explicit non-goals and claims we will not make

- No exactly-once execution claim for synchronous commands.
- No automatic retry of unknown or side-effecting operations.
- No claim heuristic VSA/taint candidates are confirmed vulnerabilities or authoritative CFG edges.
- No target process execution in the static-only investigation runtime.
- No complete architecture-support claim based only on decoder presence.
- No autonomous production self-modification without validation, provenance, rollback, and held-out evaluation.
- No claim optional external tools are installed merely because an adapter exists.

## 8. Definition of programme success

Morrow is materially closer to its goal when it can, fully offline: recover safely from crashes and resource exhaustion; analyse supported real binaries with explicit limits; recover defensible functions, control flow, values, memory effects, and source-to-sink evidence; explain conclusions with provenance and confidence; benchmark against oracle corpora; learn useful bounded strategies without poisoning or leakage; export and navigate analyst-grade dossiers; and remain deterministic, reproducible, and static-only by default.


**Session-level health implementation status:** controller reports now verify the persisted event chain after the terminal checkpoint, expose unresolved and uncertain command-intent counts, and state whether the session is eligible for resume. Eligibility does not guarantee that every in-flight command is safe to replay; reconciliation policy remains authoritative.

# Morrow: Capability Closure and Experimental Research Roadmap

**Product:** Morrow 0.0.1
**Baseline:** maintained against the current main branch; consult Git history for the exact revision
**Active engineering line:** main (dependency-aware, non-linear implementation; no long-lived phase branch)
**Operating model:** priority-first, difficulty-ordered within each priority, dependency-aware and non-linear
**Product invariants:** offline-first; static analysis by default; no execution of analysed targets as ordinary host processes; hypotheses never silently become facts.

This roadmap separates **missing capabilities** from **experimental research directions**. Existing modules, command catalog entries and prototypes are not counted as complete capabilities unless they are integrated into the unified runtime, bounded, observable, tested against meaningful fixtures, and measured against ground truth.

## 1. Goal and completion standard

The target is a locally operated reverse-engineering system that can:

1. Identify and inspect unfamiliar binaries across supported formats and architectures.
2. Recover functions, control flow, data flow, relocations, types and higher-level program structure with explicit evidence.
3. Plan and execute bounded investigations without requiring an analyst to manually select every command.
4. Explain what is known, what is inferred, what is uncertain and why.
5. Learn which analysis strategies work on which binary families, then improve future investigations using local, reproducible, rollback-safe feedback.
6. Operate without cloud inference, telemetry, a remote database or mandatory commercial reverse-engineering products.

A feature is **complete** only when it has:
- a documented input/output contract and explicit unsupported cases;
- integration into the actual Morrow runtime, not only a standalone module;
- bounded CPU, memory, recursion, output and iteration behavior appropriate to the feature;
- cancellation, failure and recovery semantics;
- positive, negative, malformed-input and budget-exhaustion tests;
- synthetic and compiled fixtures where machine-code semantics are involved;
- ground-truth precision/recall or another objective quality measure where applicable;
- reproducible local and hosted validation;
- documentation that preserves the distinction between facts, evidence, heuristics and hypotheses.

## 2. Missing capabilities, grouped by importance

Difficulty is ordered easiest to hardest **within each priority group**. It is a scheduling aid, not a fixed sequence. A feature may move earlier when it is independent, exposes a correctness blocker, or has unusually high leverage.

### P0 — Runtime integrity, bounded execution and recoverability

These are prerequisites for trustworthy autonomous work.

| Order | Missing capability | Difficulty | Current maturity | Completion evidence |
|---:|---|---|---|---|
| 1 | Cancellable chunked target reads and preflight hashing | Medium | Implemented for ELF/PE/Mach-O parser loops, ZIP member streaming, chunked PDF/OLE2 scans, controller scope/runtime preflight hashes, direct standalone-constructor hashing and lazy orchestrator reads; final integrity verification intentionally remains non-cancellable | Cancellation during a multi-chunk read/hash returns no partial digest, buffer or facts; target size and SHA-256 changes fail closed |
| 2 | Consistent target snapshot and identity binding across the complete run | Medium | Partial: targets up to 256 MiB reuse a verified immutable in-memory snapshot; larger targets use cancellable, SHA-256-verified private snapshots. Bounded reads now use short-lived allocation-aligned mmap windows without retaining a full-file map; snapshot creation still copies the complete file to temporary storage | One stable file identity, mutation detection, no mixed-version facts, resumable snapshot semantics, bounded storage |
| 3 | Per-capability resource budgets and peak-memory telemetry | Medium–Hard | Improved: isolated success and failure paths now retain worker terminal status, timeout/cancellation/abnormal-exit reason, PID/exit code, wall time, input bytes, requested memory ceiling, enforcement type and available cgroup/Job Object counters; POSIX RLIMIT_AS is explicitly labelled virtual-address-space-only | Improved: Linux in-process commands now expose sampled current RSS and an optional cooperative observed ceiling; samples are explicitly not continuous or OS-enforced. Remaining: continuous per-capability peak RSS, complete allocation accounting, Windows/macOS current-RSS adapters and calibrated budgets |
| 4 | Parser recursion, nesting and decompression-expansion limits | Medium–Hard | Partial: archive triage now caps input bytes, ZIP central-directory entries, inspected members, per-member/total decompression and compression ratio; member decompression is cancellable. Archive recursion remains disabled; inspected ZIP members now flag parent traversal, absolute/drive-qualified names and control characters without rewriting evidence or extracting files; ZIP triage also classifies symlink/special/reparse metadata, duplicate normalized names and case-insensitive collisions; other format parsers and native adapters still need dedicated budgets | Deeply nested and adversarial fixtures terminate safely with bounded diagnostics |
| 5 | Hard cancellation and crash containment for synchronous native adapters | Hard | Partial: spawn worker, POSIX process-group teardown, Linux cgroup-v2 and Windows Job Object adapters, parent-death guard, bounded IPC and atomic fact publication exist; worker failure telemetry now survives timeout/cancellation/OOM/abnormal exit | Remaining: broader OS qualification, Windows/macOS failure-path CI and in-process/native adapter coverage |
| 6 | Unified interruption, cancellation and recovery contract across CLI, API, GUI and controller | Hard | Partial | Identical terminal states and replay rules at every entry point; restart and cancellation matrix |

**P0 implementation rule:** keep the unified controller static-only. Worker isolation is for parsers and analysis adapters; it is not permission to execute the target binary.

### P1 — Analytical correctness and cross-format semantic depth

This group has the largest effect on actual reverse-engineering quality.

| Order | Missing capability | Difficulty | Current maturity | Completion evidence |
|---:|---|---|---|---|
| 1 | Mach-O dyld rebase/bind/chained-fixup parsing and symbol binding evidence | Medium–Hard | Partial: classic LC_DYLD_INFO rebase, regular bind and weak-bind opcode streams are decoded with segment/VM/file offsets, symbol names, ordinals, addends, explicit record caps and bounded stream reads. Fat slices retain per-slice fixup evidence. | Compiler-produced fixtures, lazy-bind and threaded-bind support, chained-fixup formats, malformed chains and loader-dependent values remain unresolved |
| 2 | PE base-relocation correlation to instruction operands and pointer tables | Hard | Partial: relocation blocks and fixup sites exist | PE32/PE32+ fixtures that correlate exact file-backed relocation sites to decoded operands |
| 3 | Cross-format immutable pointer/jump-table recovery | Hard | Partial: narrow ELF64 x86-64 implementation | ELF, PE and Mach-O table fixtures; relative-offset tables; target-set oracle |
| 4 | Tail-call, indirect call/jump and unwind/exception-edge recovery | Hard | Partial | Compiler fixtures for tail calls, exception metadata, indirect targets and unresolved edges |
| 5 | Alias-aware, CFG/path-sensitive taint and memory transfer semantics | Hard–Very Hard | Partial: bounded CFG and simple alias evidence; VSA checks cancellation during CFG normalization, traversal, SCC discovery and worklist evaluation, with explicit per-block instruction, relation-fact and fixed-point ceilings; immutable ELF pointer-table scans are cancellable | Multi-block source-to-sink ground truth, loops, joins, call boundaries and negative controls |
| 6 | AArch64 decoder/lifter/ABI semantic expansion | Very Hard | Partial / adapter-dependent | Differential instruction fixtures, ABI tests, compiled ELF/Mach-O samples and architecture-specific accuracy |
| 7 | Heap lifetime, escaped-pointer identity and interprocedural alias summaries | Very Hard | Open | Sound conservative summaries with explicit unknown states and cross-function memory fixtures |

**P1 rule:** preserve unresolved loader state, unknown aliasing and uncertain indirect targets. Never turn a structurally plausible target into an authoritative CFG edge without sufficient evidence.

### P2 — Reverse-engineering reconstruction and analyst-grade semantics

| Order | Missing capability | Difficulty | Current maturity | Completion evidence |
|---:|---|---|---|---|
| 1 | String, import, syscall and API semantic correlation | Medium | Partial | Cross-platform API/wrapper fixtures with provenance and explainable confidence |
| 2 | Debug-info-assisted type and object-layout reconciliation | Medium–Hard | Partial: width, stride and field-offset candidates exist | DWARF/PDB/DWARF-in-dSYM oracles, conflicting-evidence tests and cross-function reconciliation |
| 3 | Context-sensitive interprocedural summaries | Hard | Partial | Recursive call-graph, argument/return and memory-effect fixtures with bounded fixpoints |
| 4 | Irreducible CFG and exception-aware structuring | Hard | Partial: dominators, loops and switch candidates exist | Nested, irreducible, exception and non-terminating CFG corpus |
| 5 | Dependable structured pseudocode and semantic equivalence validation | Very Hard | Open | Translation validation where possible, differential IR/CFG checks and labelled decompiler corpus |

### P3 — Empirical evaluation and autonomous improvement

This is the critical group for proving that Morrow actually gets better.

| Order | Missing capability | Difficulty | Current maturity | Completion evidence |
|---:|---|---|---|---|
| 1 | Stable, versioned ground-truth corpus expansion | Easy–Medium | Partial | Fixture hashes, provenance, architecture/format labels and CI artifact retention |
| 2 | Oracle-backed precision/recall for function recovery, CFG, VSA, taint and types | Medium | Open / partial | Per-feature confusion matrices, false-positive/negative examples and regression thresholds |
| 3 | Reproducible performance and resource baselines | Medium | Partial | Repeated trials, controlled environment metadata, memory/CPU/I/O metrics and honest cache-state labels |
| 4 | Calibrated confidence and evidence-quality model | Medium–Hard | Partial | Calibration curves, reliability metrics and tests against confidence inflation |
| 5 | Shadow-mode learning with held-out binary evaluation | Hard | Partial foundation | Candidate strategy changes are evaluated without affecting production rankings |
| 6 | Learning promotion, rollback, drift and poisoning controls | Hard | Partial foundation | Signed/provenanced promotion records, holdout gates, rollback and adversarial feedback tests |
| 7 | Cross-binary strategy selection and budget allocation | Hard–Very Hard | Open | Reproducible gains on held-out binary families, with no train/evaluation leakage |

**P3 rule:** successful command execution is not evidence of analytical correctness. A strategy is promoted only when it improves a measured quality or cost metric on held-out targets without unacceptable regression.

### P4 — Product integration, interoperability and usability

| Order | Missing capability | Difficulty | Current maturity | Completion evidence |
|---:|---|---|---|---|
| 1 | Unified CLI status, inspect, resume, explain and diagnostics contract | Easy–Medium | Partial | Stable machine-readable output and command contract tests |
| 2 | Deterministic evidence dossier with provenance, limitations and confidence | Medium | Partial | Repeatable export, evidence references and schema validation |
| 3 | Reliable clean-machine offline installation and upgrade path | Medium–Hard | Partial | Linux, Windows and macOS package tests with network disabled |
| 4 | Optional differential adapters for Ghidra, Rizin and IDA | Medium–Hard | Adapter-only / environment-dependent | Version-pinned integration, explicit unavailable status and no hard dependency |
| 5 | Unified analyst workbench for CFG, disassembly, evidence graph and review | Hard | Open | End-to-end workflows, navigation, cancellation, report review and accessible status |
| 6 | Extensible local plugin/capability SDK with permission boundaries | Hard | Open | Versioned adapter contract, sandboxed extension tests and fail-closed authorization |

## 3. New and experimental features

These are **proposals**, not delivered capabilities. They should be prototyped behind explicit feature flags and promoted only after evidence. Their order is also easiest-to-hardest within each importance group.

### E-P0 — Experiments that improve safety and validation leverage

| Order | Experimental feature | Difficulty | Why it matters | Promotion gate |
|---:|---|---|---|---|
| 1 | Parser property-based and coverage-guided fuzzing harness | Medium | Base harness, seed generator and minimized corpus replay merged: 117-case deterministic smoke, 180 committed replay seeds (166 coverage-minimized plus 14 named fixtures), and optional Atheris target. A first 121-second Linux x86-64 campaign completed 25,345 runs, 681 coverage edges, 1,195 features, 241 new units and 68 MiB peak RSS with no crash; see docs/PARSER_FUZZ_QUALIFICATION.md | Repeat campaigns by format/architecture, retain any crash as a regression fixture; no target execution |
| 2 | Resource-budget calibration from corpus telemetry | Medium | Derives useful defaults from real workloads rather than guesses | Hard caps remain enforced; calibration cannot raise security ceilings automatically |
| 3 | Content-addressed immutable target snapshot/cache | Medium–Hard | Base delivered: SHA-256/size-bound in-memory snapshots up to 256 MiB and cancellable file-backed snapshots above that threshold. Range reads map only short-lived aligned windows; true section-backed caching and parser-wide range migration remain open | Hash/size binding, cache integrity, invalidation and bounded storage |
| 4 | Isolated parser worker prototype | Hard | Tests hard timeouts and memory containment for native/synchronous work | Kill/restart tests, bounded IPC, no partial evidence, cross-platform fallback |

### E-P1 — Experiments that expand analytical depth

| Order | Experimental feature | Difficulty | Why it matters | Promotion gate |
|---:|---|---:|---|---|
| 1 | Cross-engine instruction/CFG differential testing | Medium | Uses independent tools as test oracles without making them runtime dependencies | Version-pinned, disagreement retained as evidence rather than majority-vote truth |
| 2 | Relocation-guided jump-table hypothesis generation across PE/Mach-O | Hard | Extends indirect-flow recovery beyond current ELF support | Exact operand provenance, held-out precision/recall and conservative unresolved state |
| 3 | Lightweight symbolic execution over lifted IR | Hard | Explores branch constraints without launching target processes | Strict path/instruction budgets, unsupported instruction fail-closed behavior |
| 4 | ARM64 abstract interpretation and ABI-aware interprocedural summaries | Very Hard | Makes non-x86 support substantive | Differential instruction oracle and compiled multi-ABI fixtures |
| 5 | Semantic binary diff and change-impact graph | Very Hard | Explains behavior-relevant changes between versions | Stable function matching, provenance and false-match measurement |

### E-P2 — Experiments that improve reconstruction and explanation

| Order | Experimental feature | Difficulty | Why it matters | Promotion gate |
|---:|---|---:|---|---|
| 1 | Binary-family fingerprinting and clustering | Medium | Groups similar binaries to select relevant analysis strategies | Held-out cluster stability and explainable features |
| 2 | Incremental function-level analysis cache | Medium–Hard | Reuses unchanged work between binary versions | Content-addressed dependencies, invalidation tests and deterministic output |
| 3 | Local-only model-assisted pseudocode explanation | Hard | Can improve analyst navigation and hypothesis generation without cloud services | Optional local model; no direct fact/CFG mutation; citations to instruction evidence |
| 4 | Automated fixture synthesis from compiler variants | Hard | Expands architecture/compiler/optimization coverage | Generated fixtures independently labelled and reproducible |
| 5 | Evidence-constrained semantic naming suggestions | Hard | Helps assign names to functions and structures | Suggestions remain hypotheses until independently corroborated |

### E-P3 — Experiments for adaptive autonomous analysis

| Order | Experimental feature | Difficulty | Why it matters | Promotion gate |
|---:|---|---:|---|---|
| 1 | Active-learning queue for uncertain findings | Medium | Directs additional analysis toward the most informative unresolved questions | Measured reduction in uncertainty, bounded cost |
| 2 | Per-binary-family strategy bandit in shadow mode | Hard | Learns which analysis sequence is most effective for a target class | Held-out improvement, exploration limits and rollback |
| 3 | Self-generated regression tests from confirmed corpus findings | Hard | Turns validated discoveries into future protection | Human/oracle approval before promotion; generated tests cannot label themselves as truth |
| 4 | Automated analysis-plan mutation and A/B evaluation | Very Hard | Allows Morrow to improve its own investigation schedule | Sandboxed planner variants, no policy mutation, holdout gates and reproducibility |
| 5 | Local knowledge graph of recurring code patterns | Very Hard | Carries evidence-backed patterns across investigations | Provenance, versioning, poisoning resistance and no unverified pattern promotion |

### E-P4 — Experimental product features

| Order | Experimental feature | Difficulty | Why it matters | Promotion gate |
|---:|---|---:|---|---|
| 1 | Terminal evidence navigator | Medium | Delivers immediate review value before a full GUI | Keyboard navigation and stable report schema |
| 2 | Local API/SDK for custom static analyzers | Medium–Hard | Enables extension without modifying the core | Capability permissions, versioned contract and isolation |
| 3 | Offline analyst workbench prototype | Hard | Unifies CFG, disassembly, evidence and hypotheses | Usability tests, no cloud dependencies and provenance on every view |
| 4 | Optional plugin marketplace/package signing | Very Hard | Enables ecosystem growth | Signature verification, supply-chain controls and permission review |

## 4. Non-absolute implementation workflow

The programme uses a rolling queue, not a waterfall. It should continuously select the next valuable feature rather than waiting for every item in one priority group.

### Continuous execution loop

1. **Recon:** inspect the live implementation, call graph, tests, feature flags and current branch. Do not assume roadmap descriptions are still accurate.
2. **Select:** choose the highest-value feature whose dependencies are satisfied. Prefer a small, independently testable vertical slice. A lower-priority feature may jump the queue if it is independent and materially improves quality or unblocks several others.
3. **Specify:** write the contract, invariants, unsupported cases, budget behavior and evidence requirements before changing implementation.
4. **Implement:** integrate into the actual runtime. Avoid disconnected prototypes and duplicate abstractions.
5. **Test locally:** unit tests, negative tests, malformed inputs, cancellation and budget-exhaustion tests.
6. **Test with real static fixtures:** compile benign fixtures for relevant architectures/formats; inspect them without executing the produced target binaries.
7. **Measure:** update precision/recall, false-positive examples, resource cost and runtime stability when the capability affects analysis quality.
8. **Audit:** inspect the diff, security boundaries, evidence provenance, static-only policy, checkpoint compatibility and failure semantics.
9. **Document:** update the capability map, roadmap, release notes and limitations.
10. **Ship:** commit a coherent increment, push a focused branch/PR, wait for hosted gates, diagnose failures and rerun.
11. **Replan immediately:** move to the next independent feature. Do not wait for unrelated roadmap items or a whole priority group to finish.

### Scheduling rules

- P0 safety and integrity work is protected, but does not block independent P1, P3 or P4 increments.
- Prefer medium slices with measurable acceptance over prematurely starting very-hard architecture rewrites.
- Split large features by format, architecture, evidence type and consumer interface.
- Parallelize only when ownership and schemas are independent.
- A failed test or oracle result changes the queue; it is not worked around by weakening the assertion.
- Keep experimental implementations behind flags and separate from stable defaults.
- Do not merge a stack of dependent PRs out of order. Keep PR dependencies explicit.
- Do not claim a capability is complete merely because a module or adapter exists.

## 5. Quality gates: "working good" definition

Every shipped slice must pass the gates relevant to it:

| Gate | Required check |
|---|---|
| Correctness | Positive, negative, malformed and boundary-condition tests |
| Integration | Actual unified runtime path invokes the feature and reports its status |
| Cancellation | Cooperative cancellation leaves no partial authoritative facts |
| Resource safety | CPU, memory, recursion, output and iteration limits are explicit |
| Evidence quality | Provenance retained; heuristic and unresolved results remain labelled |
| Regression | Existing suite passes; targeted fixture corpus does not regress |
| Empirical quality | Precision/recall or appropriate oracle metric improves or remains within threshold |
| Portability | Relevant Linux/Windows/macOS and native/fallback paths verified |
| Offline | Tests run with network access disabled wherever offline behavior is claimed |
| Recovery | Restart, checkpoint, replay and corruption behavior tested where state is persisted |
| Documentation | Capability maturity, limitations and reproducible commands updated |
| Delivery | Clean diff, commit, hosted CI and PR status recorded |

## 6. Initial rolling queue

This is the initial queue after reconnaissance. Recompute it after every completed slice.

| Queue | Work item | Why now | Exit condition |
|---:|---|---|---|
| 1 | Extend windowed/section-level mappings and parser range APIs | Section-relative read/chunk APIs back unified string extraction; function discovery consumes bounded code slices; ELF metadata tables are capped; capability correlation consumes parsed imports plus bounded strings; xrefs use bounded entry-point and target previews. VSA and function indexing consume verified read-only mmap-backed images without target-sized Python bytes copies; metadata identification skips its redundant eager string pass in favor of the section-aware scanner; file-backed snapshot creation still copies the source in full | Migrate remaining high-cost consumers, enforce table/section budgets, preserve cancellation and target hash binding, and measure RSS on large real binaries |
| 2 | Add per-capability peak-memory and parser-recursion budgets | Existing wall/CPU/output/fact accounting does not enforce peak RSS or all recursive parser paths | Observable deterministic budget exhaustion, worker containment where needed and no partial facts |
| 3 | Adapt remaining parser consumers to range-backed buffers | String extraction scans file-backed sections; function indexing uses bounded code-slice materialization; capability correlation now consumes existing evidence facts; xrefs, deep analysis and dossier paths retain legacy whole-buffer interfaces | Per-format compatibility tests, bounded working sets, no hidden whole-file copies, and immutable target identity |
| 4 | Expand parser fuzz qualification across formats and architectures | One 121-second Linux x86-64 campaign and a 180-input committed replay corpus are recorded; no crashes found in that campaign | Repeat campaigns with format-specific corpora, retain crash regressions, and qualify Linux/Windows/macOS plus ARM64 where available |
| 5 | Add oracle metrics to existing ground-truth fixtures | Establishes objective quality baselines before analytical expansion | Precision/recall artifacts for function/CFG/relocation/VSA/taint |
| 6 | Implement Mach-O rebase/bind evidence slice | Closes a cross-format semantic gap using existing Mach-O parser foundation | Compiler fixtures, malformed-input tests and explicit dyld uncertainty |
| 7 | Implement PE relocation-to-instruction correlation | Extends current base-relocation metadata into usable evidence | Exact instruction-byte/operand correlation fixtures |
| 8 | Improve taint memory aliases and CFG joins | Directly improves vulnerability-review quality | Labelled multi-block ground truth and false-positive regression |
| 9 | Expand ARM64 semantics with differential fixtures | Closes a major architecture maturity gap | Instruction and ABI coverage report |
| 10 | Build shadow-mode learning and promotion/rollback | Makes self-improvement measurable and safe | Held-out performance/quality gains with rollback |
| 11 | Add cross-binary strategy selection | Converts learning data into validated autonomous planning | Reproducible improvement on unseen binary families |
| 12 | Advance structured decompilation and analyst workbench | Converts analysis depth into practical analyst value | Evidence-linked pseudocode and end-to-end review workflows |

### Queue jump criteria

A new feature can move ahead of the queue if:
- it closes a security or data-integrity defect;
- it is a smaller independent slice with strong measurable value;
- it is a prerequisite for several higher-value capabilities;
- current tests expose a false-positive or correctness problem;
- a new experimental result demonstrates a better path.

## 7. Explicit non-goals and guardrails

- No cloud LLM, hosted inference, remote telemetry or mandatory external database in the offline core.
- No automatic execution of analysed binaries as part of ordinary static analysis or validation.
- No unverified AI-generated function names, types, CFG edges or vulnerability claims promoted to facts.
- No automatic learning promotion from a single binary or a successful command status.
- No unbounded symbolic execution, recursion, decompression, parser loops or generated tests.
- No requirement that Ghidra, IDA or Rizin be installed for Morrow to operate.
- No broad rewrite merely to make architecture look cleaner when a narrow integration is safer and measurable.

## 8. Status vocabulary

- **Implemented:** code exists and is integrated, but may not yet meet the full completion gate.
- **Partial:** a bounded subset is integrated; unsupported cases are explicit.
- **Experimental:** feature-flagged prototype or research direction; not part of stable guarantees.
- **Open:** no dependable integrated implementation.
- **Verified:** completion gates passed on the declared fixtures and environments. This does not imply universal correctness.

The roadmap is a living decision system. Reorder it from evidence after every vertical slice; do not treat its queue as a rigid sequence.


## 9. Implementation checkpoint — 2026-12-12

**Partial — bounded target access and windowed mmap.** AnalysisState.read_target_range() validates integer offsets/lengths, rejects overflow and out-of-bounds requests, enforces a caller-supplied byte budget, and maps only the allocation-granularity-aligned window needed for the requested range. Each mapping is closed immediately after copying the requested bytes. iter_target_chunks() now obtains each bounded chunk through that range path and checks cooperative cancellation between chunks. String extraction requests only its existing 2 MiB analysis window. The first range request creates a SHA-256-verified private snapshot, but does not create or retain a full-file mmap.

Explicit legacy full-buffer/bytes requests can still promote that same immutable snapshot to a full-file mapping; they do not reopen a potentially changed source file. Other parser consumers and native adapters still need range-aware contracts. Snapshot creation still copies the entire source to temporary storage, so this change bounds mapped working sets, not temporary disk use.

Validation: **1,147 passed, 3 skipped, and 45 subtests passed**; git diff --check passed. A 257 MiB padded ELF qualification read the first and last ranges and iterated 16 MiB in chunks with no full-file mmap created; measured process peak RSS was **34,940 KiB (~34.1 MiB)**. This is a focused range-I/O qualification, not a claim that full ELF analysis of arbitrary 257 MiB files stays below that RSS.


### 2026-12-12 implementation checkpoint — per-command resource accounting

- Added a shared AnalysisResourceBudget contract with independent monotonic counters for cooperative work checkpoints, target bytes read, and bytes materialized; it also exposes a scoped recursion-depth guard for recursive analysis routines.
- Each orchestrator command receives a fresh budget. AnalysisState.check_cancelled() charges work units; full target reads and range reads charge target-read and materialized-byte budgets; serialized fact output is charged before facts are committed.
- A resource exhaustion raises ResourceBudgetExceeded, yields the explicit BUDGET_EXHAUSTED command status, discards the command's partial facts, records budget limits/consumption in command resource metrics, and blocks dependent commands while independent work may continue.
- Runtime reporting distinguishes budget exhaustion from parser failure and policy rejection.
- Default cooperative limits per command: 2,000,000 work checkpoints, 512 MiB target reads, 256 MiB materialized bytes, and recursion depth 128. Callers can override the four limits per command ID through the orchestrator/runtime resource_budget_limits argument. These are logical cooperative limits, not hard RSS enforcement; synchronous native code still requires isolated workers for hard containment.


## OS-enforced capability worker isolation (2026-12-12)

Built-in capabilities execute in fresh spawn workers. Linux uses a private
cgroup v2 leaf with `memory.max`, optional `pids.max`, swap disabled, and
cgroup-wide cleanup when an already-enabled writable hierarchy is available.
Windows uses Job Objects for process/job memory, CPU-time, active-process, and
kill-on-close limits; this adapter still needs Windows-host qualification.
POSIX resource limits and process-group cleanup remain the fallback where
cgroup delegation is unavailable. The parent validates bounded worker IPC and
publishes facts only after validating the complete result. Custom/injected
commands remain in-process by default. See `docs/RUNTIME_RESOURCE_MODEL.md`.


### 2026-12-12 implementation checkpoint — spawn-based capability workers

- Replaced the fork transport with a fresh-interpreter spawn transport for built-in POSIX capabilities; no fork fallback is attempted.
- Added bounded preflight serialization for worker inputs (64 MiB default) and retained bounded JSON result IPC. Non-importable/non-serializable callables fail closed.
- Detached worker state from parent cancellation callbacks, cached target bytes, mmap objects and temporary snapshot handles. Workers reopen target files and validate the expected identity through the existing read path.
- Worker results now return the small set of legitimate state mutations (format, architecture, entry_point) plus resource-budget consumption. The parent validates both before publication.
- Fixed fact publication ordering: all declared facts are checked before any worker facts are committed.
- Custom/injected commands remain in-process by default. Explicitly isolated custom commands must be importable and serializable; they are never silently rerouted through fork.
- Windows/non-POSIX hard resource enforcement and cgroup/job-object memory containment remain open; RLIMIT_AS still limits virtual address space rather than physical RSS.


### 2026-12-12 implementation checkpoint — OS containment and worker lifecycle

- Added Linux cgroup v2 discovery without enabling or modifying parent controller configuration. A private leaf applies `memory.max`, `memory.oom.group=1`, `memory.swap.max=0` where available, and `pids.max` when the pids controller is already delegated.
- Workers wait behind a parent-controlled start gate until their PID is attached to the cgroup or Windows Job Object. A failed attachment does not release the worker to execute.
- Added Windows Job Object limits for process/job memory, process/job CPU time, active process count, and kill-on-close. The implementation is present but requires Windows-host CI qualification before being treated as production-verified.
- Added cgroup peak/event metrics and explicit containment-mode reporting. `MORROW_WORKER_CGROUP_ROOT` selects an existing delegated hierarchy; `MORROW_REQUIRE_CGROUP_V2=1` makes Linux startup fail closed if hard memory containment is unavailable.
- Cleanup now covers descendants that outlive the worker entry process: cgroup-wide cleanup on Linux, Job Object close/termination on Windows, and process-group cleanup on POSIX fallback hosts. A worker-side parent-liveness guard also terminates its process group after abrupt parent loss and attempts to remove its cgroup leaf.
- The EC2 host was qualified with a root-run worker: cgroup v2 memory/pids enforcement attached successfully, peak memory and process metrics were collected, and no temporary worker cgroups remained. The `reforge` service account lacks write access to the host root hierarchy and therefore correctly uses the `rlimit_as_only` fallback until a writable delegated subtree is configured.
- Focused worker/containment tests cover cgroup configuration, fail-closed behavior, bounded IPC, and descendant cleanup. Windows runtime qualification, Windows file-growth containment, and macOS hard-memory enforcement remain open.
- Final Linux EC2 regression: 1,171 passed, 6 skipped, and 45 subtests passed (129.00 seconds). The full suite ran as the unprivileged `reforge` account; its cgroup OOM test is skipped there. Separate root-only EC2 checks passed for kernel cgroup OOM enforcement and parent-crash worker cleanup. Windows-specific Job Object cleanup tests are present and will execute on the repository Windows CI runner.


### 2026-12-13 implementation checkpoint — section-relative parser access

- Added `AnalysisState.read_target_section()` and `iter_target_section_chunks()` for normalized file-backed sections. Both validate integer/hex raw offsets and sizes against the immutable target size; virtual-only, negative, malformed, and out-of-bounds ranges fail closed.
- Section reads reuse the SHA-256-verified snapshot and the existing short-lived aligned mmap-window implementation. Chunk iteration never retains a full-file mmap for large targets and preserves cooperative cancellation/resource accounting.
- Unified `extract_strings` now scans normalized file-backed sections across the target, not only the first 2 MiB. It uses 1 MiB chunks, carries printable runs across chunk boundaries (bounded to 4 KiB), deduplicates categories, and caps section scanning at 64 MiB per command. If no valid normalized sections exist, it explicitly reports and uses the 2 MiB header-prefix fallback.
- Scope remains partial: function indexing's code-slice materialization, VSA memory-table construction, standalone BinaryIntelEngine initialization and several standalone parsers still use whole-buffer inputs. The immutable snapshot is still copied in full to temporary storage before large-target range reads.
- Targeted validation: **25 orchestrator tests passed, with 11 subtests**. Coverage includes malformed/out-of-bounds section ranges, chunk iteration, cross-boundary URL extraction, extraction from a section beyond the former 2 MiB limit, and explicit partial status for the header-prefix fallback.
- Full Linux EC2 regression: **1,175 passed, 6 skipped, and 45 subtests passed** (127.95 seconds). `py_compile` and `git diff --check` also passed.

### 2026-12-13 implementation checkpoint - evidence-backed capability correlation

- Extracted the CAPA-inspired rule matcher into BinaryIntelEngine.detect_capabilities_from_evidence(), which accepts parsed imports and categorized string evidence without requiring a target buffer.
- Migrated the unified detect_capabilities command to consume the existing metadata and bounded strings facts. The command no longer calls read_target_buffer() or constructs a second BinaryIntelEngine over the complete target.
- Added the declared capability_scan fact with status, upstream string-scan status, import/string counts, positive match count, and evidence scope. Only complete_for_selected_ranges upstream string evidence can produce that status; truncated, missing, or unknown scan status remains bounded_partial.
- Positive matches are preserved as evidence even when the string scan is partial. An empty match list under partial evidence is not a complete negative conclusion.
- Regression coverage verifies capability parity for import/string indicators, no whole-target read in the unified command, and partial status propagation for truncated and unknown upstream scans.
- Focused validation: **34 passed and 11 subtests passed**. Full Linux EC2 regression: **1,187 passed, 6 skipped, and 54 subtests passed**. py_compile and git diff --check passed.
- Remaining whole-buffer paths include xref extraction, VSA memory-table construction, function indexing code-slice materialization, and several standalone format analyzers. Snapshot creation still copies the complete source to temporary storage.


### 2026-12-13 implementation checkpoint - bounded cross-reference extraction

- Extracted xref recognition into a reusable code-slice function with explicit file/virtual bases, a hard result ceiling, and an optional bounded target-preview reader.
- Migrated the unified extract_xrefs command to select the entry-point offset or a validated executable section from normalized metadata and read no more than 512 code bytes through AnalysisState.read_target_range().
- RIP-relative string previews now read at most 40 bytes from the immutable target snapshot. The unified command no longer constructs BinaryIntelEngine over the full target.
- Added xref_scan metadata (scope, bytes scanned, window offset, result count/limit and status). The normal status is complete_for_entrypoint_window, explicitly limited to the selected 512-byte window; result-cap exhaustion and header-prefix fallback are bounded_partial.
- Preserved the legacy standalone BinaryIntelEngine.extract_all_xrefs API and its existing 512-byte entry-point-window behavior.
- Regression tests cover CALL/JMP/RIP-relative decoding, bounded preview reads, no whole-target materialization in the unified command, and explicit fallback status.
- Focused validation: **36 passed and 11 subtests passed**. Full Linux EC2 regression: **1,189 passed, 6 skipped, and 54 subtests passed** (128.61 seconds). py_compile and git diff --check passed.


### 2026-12-13 implementation checkpoint — mmap-backed VSA image input

- Replaced the VSA command's 256 MiB read_target_bytes() ceiling with a 512 MiB read_target_buffer() ceiling.
- Large targets now reuse the SHA-256-verified private snapshot and read-only mmap path, avoiding a second target-sized Python bytes allocation before ELF metadata parsing and immutable pointer-table construction.
- Preserved the existing ELF structural budgets and the 1 MiB / 65,536-entry default immutable table limits. The memory table is still published only after the builder completes; budget exhaustion continues to discard partial entries.
- Updated the RELRO jump-table integration test to force the mmap path with a small fixture, validating that the ELF parser and memory-table builder accept the buffer protocol without requiring a 257 MiB test artifact.
- Scope limitation: the mapping is still whole-file addressable and snapshot creation still copies the source into temporary storage. This reduces duplicate resident allocation, but does not complete the range-native ELF parser migration. Targets above 512 MiB remain unavailable to this VSA memory-image path.


### 2026-12-13 implementation checkpoint — investigation prefix evidence integrity

- Added persistent per-stage analysis_scopes to investigation state serialization.
- Replaced implicit fixed-prefix reads in stages 2, 3, 6, 8 and 9 with a common bounded-prefix reader that records bytes read, target size, coverage, truncation, limit, and complete/partial status.
- Each read compares the opened file descriptor's device, inode, size and modification time before/after the read and fails if the file changes during that operation.
- Reconnaissance and static-analysis evidence now explicitly says when it is prefix-limited and lowers confidence for partial input.
- Emulation evidence includes its input scope. Heuristic findings carry their scan scope; an empty scan over a prefix is explicitly recorded as no candidates in the scanned prefix, not proof of absence.
- Deliverables now preserve the original target SHA-256 separately from the analyzed-prefix digest and export all stage scopes plus aggregate completeness.
- Limitation: these legacy consumers still analyze bounded prefixes rather than all target sections. The change makes scope honest and auditable; range-native full-target investigation remains open.
- Focused evidence-integrity, investigation-platform, HIL and authorization regression: 77 passed, 5 subtests passed.


### 2026-12-13 implementation checkpoint — legacy CLI input bounds

- Centralized 44 legacy CLI whole-file reads through a bounded reader with a 256 MiB materialization ceiling.
- The reader rejects oversized inputs before allocation, caps the read at ceiling plus one byte, and rejects file identity/size/mtime changes during materialization.
- Added boundary tests for accepted files, oversized files, invalid negative budgets and boolean budgets.
- Limitation: commands still require whole-file materialization below the ceiling; parser allocations can exceed input size. This is a fail-closed safety boundary, not a streaming migration.


### 2026-12-13 implementation checkpoint — worker peak-RSS observability

- Successful isolated worker results now include process peak RSS in bytes where the platform exposes a known ru_maxrss unit: Linux KiB is normalized to bytes; macOS/BSD byte values remain bytes.
- Every reported value carries a source label. Unknown platform units and unavailable resource APIs produce an explicit unavailable state rather than a guessed conversion.
- The parent validates the metric type and non-negative range before exposing it in command resource metrics.
- Existing cgroup memory.peak, pids.peak, and event counters remain authoritative for worker-group containment when a delegated cgroup is available; process ru_maxrss is a per-process high-water mark, not an allocation total or a hard limit.
- Focused worker, containment, and orchestrator regression: **52 passed, 3 skipped, 20 subtests passed**.
- Remaining limitation: killed/OOM workers may not return process-level peak RSS. Cgroup event counters can identify OOM kills only where those counters are available. Windows Job Object peak-memory metrics still require Windows-host qualification.


### 2026-12-13 implementation checkpoint — classic Mach-O dyld fixup evidence

- Added bounded decoding for LC_DYLD_INFO and LC_DYLD_INFO_ONLY classic rebase, regular-bind and weak-bind opcode streams.
- Rebase evidence includes segment index/name, segment-relative offset, VM address, file offset when file-backed, rebase type and slot width. Bind evidence additionally includes symbol, symbol flags, library ordinal, bind type and addend.
- Stream ranges are checked against the input before access and capped at 4 MiB each. Decoded fixup records are capped at 100,000 per stream. ULEB/SLEB decoding rejects truncated and overflowing encodings.
- Segment VM/file ranges are checked before publishing fixup locations. Malformed or unsupported opcodes produce explicit partial-analysis warnings; they do not become authoritative relocation results.
- Fat Mach-O slices preserve their own fixup evidence and the container aggregates the counts/status while retaining slice identity.
- Synthetic regressions cover successful rebase/bind decoding, out-of-segment locations, out-of-file stream ranges, unsupported threaded bind opcodes and absent dyld metadata.
- Explicitly unsupported in this increment: chained fixups, lazy-bind multi-sequence decoding, threaded bind opcodes, export-trie decoding and runtime-resolved pointer values. No runtime loader values are inferred.
- Focused validation: **17 passed**, including parser fuzz harness regression.


### 2026-12-13 implementation checkpoint — archive partial-analysis contract

- ZIP triage detects encrypted members from central-directory flags and records them as uninspected rather than attempting passwordless reads or implying coverage.
- Per-member decompression/CRC failures are isolated: the damaged member is skipped, a bounded diagnostic is recorded, and later members remain eligible for inspection.
- Archive metadata exposes encrypted-member count, member-read-error count, inspection truncation and an explicit analysis_complete boolean. It is false whenever an entry is encrypted, member reading fails, inspection is truncated, or a decompression budget blocks content.
- Cooperative cancellation remains a control-flow exception and is not swallowed by member-level error handling.
- Synthetic regressions cover encrypted-entry handling, CRC corruption isolation and member-cap partial reports.
- Scope remains metadata/content triage only: no archive extraction, nested recursion or password recovery is performed.


### 2026-12-13 implementation checkpoint — range-backed function-index reads

- Extended WholeBinaryFunctionIndexer with an optional validated `read_range(offset, length)` contract. Existing standalone callers retain their bytes/mmap behavior; unified orchestration supplies AnalysisState.read_target_range so function code windows, entry stubs, C-string evidence, GOT slots, and hex-view bytes are copied only as bounded ranges from the hash-verified snapshot.
- Function discovery remains capped at 64 MiB total and 1 MiB per function. The callback validates exact returned lengths and inherits snapshot binding, cancellation checks, and per-command target-read/materialization budgets.
- Unified function indexing and deep-function analysis now use this range-backed contract. Header/table parsing still reads small bounded structures from the read-only buffer interface; this is not a claim that every parser is fully range-native.
- Cached full-buffer requests now charge the requesting command's target-read budget even when the immutable mmap was created by an earlier command. This closes a per-command accounting bypass; mmap-backed access is counted as target bytes read, not as a Python allocation.
- Regression coverage verifies range-reader use during compiled ELF function discovery, bounded aggregate code reads, and budget enforcement on a cached mmap.
- Snapshot creation still copies the complete source into a private temporary file. Eliminating that copy requires a platform-qualified immutable snapshot primitive or a stronger source-file locking/version contract and remains open.


### ELF parser range reads and VSA pointer-table evidence

The ELF64 x86-64 parser now obtains identification/header fields, program and section headers, dynamic entries, symbol/relocation entries, and PLT scan windows through the validated snapshot range reader. Section-name and symbol string tables remain explicitly bounded materializations under existing parser budgets. The immutable pointer-table builder continues to read only bounded aligned slots and inherits snapshot identity, cancellation, and per-command byte accounting through that same reader. The VSA engine consumes the resulting bounded evidence table; it does not receive a raw image buffer. This does not yet make every ELF consumer or every binary-format parser range-native.


### 2026-12-13 implementation checkpoint — small-target range accounting

- Corrected the first small-target range read: when it materializes the complete in-memory cache, the command now charges the full source read and retained cache allocation in addition to the requested range copy.
- Later reads served from the populated cache charge only the requested range and returned allocation; they do not charge the source read again.
- Added a regression that checks both the first materialization and subsequent cache-hit accounting.
- This is logical per-command resource accounting. It does not claim that cache allocation is incremental or that RSS is continuously measured.


### 2026-12-13 implementation checkpoint — PE/Mach-O snapshot range integration

- Added optional exact-length range-reader contracts to PE32/PE32+ and Mach-O analyzers while preserving bytes-only constructor behavior.
- Routed PE headers, import/export/TLS/relocation structures and section entropy through bounded reads; file and section entropy now use 64 KiB windows.
- Routed Mach-O load commands, symbol records, code-signature metadata and classic dyld streams through bounded reads. Fat slices are memoryview subranges with parent-offset translation rather than copied slice buffers.
- Added explicit 16 MiB symbol-string-table and 4 MiB entitlement payload ceilings; the existing 4 MiB dyld stream ceiling remains.
- Threaded `AnalysisState.read_target_range` through unified binary identification and added callback-equivalence, short-read, thin Mach-O and fat Mach-O regression tests.
- Scope remains bounded: standalone consumers can still pass bytes/mmap without a callback, and downstream whole-buffer consumers are not thereby converted.


## Completed next increment — ELF analyzer snapshot ranges (2026-12-13)

- [x] Route unified ELF identification through the verified snapshot range reader.
- [x] Convert ELF header, program-header, section-header, dynamic-entry, and symbol-entry decoding to exact-length range reads.
- [x] Compute file/section entropy from bounded 64 KiB windows (16 MiB sample ceiling).
- [x] Bound section-name strings to 4 MiB, dynamic/symbol strings to 16 MiB, and interpreter strings to 4 KiB.
- [x] Preserve bytes-only construction and add short-read, bounds, callback-equivalence, and cancellation regression coverage.
- [ ] Continue migrating legacy BinaryIntelEngine consumers that still require full-image bytes; this increment does not claim end-to-end range-native analysis.


## 2026-12-13 implementation increment — fact-composed dossier

- [x] Stop the orchestrator's final dossier command from rematerializing the complete target and rerunning the legacy monolithic dossier pipeline.
- [x] Compose the dossier from facts already produced by dependency-ordered commands.
- [x] Include target identity, command/scan coverage, fact provenance, bounded evidence lists, and explicit limitations.
- [x] Preserve compatibility-oriented summary keys for artifact identity, format, architecture, sections, imports/exports, capabilities, vulnerabilities, strings, and xrefs.
- [x] Add regressions proving no full-buffer read, deterministic output, explicit partial coverage, provenance, and collection ceilings.
- [ ] Continue range/stream migration in the standalone rich dossier, xref/deep-analysis consumers, and specialist engines; this increment does not make the full analysis pipeline range-native.

## 2026-12-13 implementation increment — range-backed pattern search

- [x] Add exact-length bounded reads for pattern evidence and context.
- [x] Scan ASCII, UTF-16LE and wildcard-hex patterns in 64 KiB windows with cross-window overlap.
- [x] Preserve match offsets and virtual-address/section resolution while avoiding a second whole-image regex scan buffer.
- [x] Expose the range-backed scanner through AnalysisOrchestrator.smart_query, bound to the session's verified snapshot.
- [x] Add boundary, equivalence, short-read and invalid-query regressions.
- [ ] Migrate remaining dossier generators and specialist analysis engines to range/stream contracts; ship independent slices whenever their contracts are testable.


## 2026-12-13 implementation increment — range-only indexer consumers

- [x] Separate the function indexer's logical target size from its optional backing bytes/mmap object.
- [x] Keep the existing bytes/mmap API compatible; require a range reader when target size is not addressable by the supplied buffer.
- [x] Remove full-buffer requests from unified function indexing and deep-function analysis.
- [x] Remove the whole-file mmap request from the VSA immutable pointer-table path; retain its 512 MiB eligibility ceiling and bounded pointer-table budget.
- [x] Route deep call-site file-backed pointer reads through exact 8-byte snapshot ranges.
- [x] Add regressions for range-only function discovery, size-contract rejection, bounded read totals and absence of a full mapping.
- [ ] Continue migrating binary identification, standalone rich dossier, and specialist engines; initial snapshot creation still copies the source into private temporary storage.


### Range-backed binary identification

The unified `identify_binary` command now probes a bounded 64-byte prefix and passes the verified snapshot range reader plus the logical target size into ELF, PE, and Mach-O metadata parsers. Parser address-space bounds use the complete target size while fixed headers, tables, strings, and entropy samples are fetched through exact-length bounded reads. Fat Mach-O slice validation and PE extended-header probing use the same logical-size/range contract. Bytes-based standalone APIs remain compatible. This removes the orchestrator's unconditional whole-target buffer request for metadata identification; it does not remove the initial verified source-to-snapshot copy, nor does it make non-ELF/PE/Mach-O legacy format handlers range-native.


### Bounded standalone intelligence dossier

`BinaryIntelEngine.get_range_backed_dossier()` provides a separate, explicitly scoped dossier for range-backed targets. It accepts a verified target digest, caps string-scan bytes (maximum 16 MiB) and per-category evidence counts, and reports exact scan coverage and omitted specialist-engine work. It never represents an incomplete prefix as the complete artifact. The legacy `get_full_dossier()` rejects prefix-plus-range instances instead of silently producing truncated size/hash/whole-image specialist results; callers with complete bytes retain the existing rich dossier behavior.


### Range-backed ZIP/APK triage

Archive triage now exposes `triage_container_range(read_range, target_size)` for ZIP/APK inputs. A seekable read-only facade services ZIP central-directory and member reads directly from the verified snapshot range API. Member decompression remains chunked and subject to existing per-member, aggregate-uncompressed, entry-count, and compression-ratio budgets. No archive-wide byte buffer is created. Other container formats remain explicitly unsupported by this range entry point and return incomplete-coverage metadata; they do not silently fall back to whole-image reads.


### 2026-12-14 implementation increment — Windows worker containment qualification

- Extended Windows Job Object snapshots to report the effective per-process memory ceiling, aggregate job memory ceiling, active-process ceiling, and configured limit flags alongside peak-memory telemetry.
- Added Windows-host integration tests that create a real child process, assign it to a Job Object, query the effective limits, explicitly terminate it, and separately verify kill-on-close cleanup.
- Added a dedicated `windows-latest` GitHub Actions job so Windows Job Object lifecycle checks execute on Windows rather than relying on Linux mocks or cross-compilation.
- Qualification passed on commit `591b17b84625caabbb6b616b1feb18652995af8a` in [Hardened CI run 49150616453](https://github.com/Midnight-Abyss/9R0JE6T-R10T/actions/runs/49150616453): the dedicated Windows Job Object job passed (4 passed, 5 Linux-only skips). Windows file-growth containment and every native-adapter path remain outside this qualification.


### 2026-12-14 Windows-host regression correction

- The first hosted Windows qualification exposed three Linux cgroup-discovery tests that lacked platform guards; they are now explicitly Linux-only instead of asserting Linux behavior on Windows.
- The hosted runner also demonstrated that closing the Job Object handle alone did not provide the expected child-process exit in the integration test. Job Object cleanup now explicitly calls `TerminateJobObject` before closing the handle; kill-on-close remains configured as a secondary kernel cleanup guarantee.
- The corrected behavior passed in the same Windows-host CI run recorded above.


### 2026-12-14 implementation increment — Windows worker temporary-scratch growth guard

- Windows isolated workers now receive a private temporary directory through `TMP`, `TEMP`, `TMPDIR`, and Python's `tempfile` configuration.
- The parent monitors regular-file growth in that directory while the worker runs and checks again after completion; crossing `WorkerLimits.file_bytes` terminates the Job Object and reports `worker_file_growth_limit` with the observed byte count.
- A Windows-host integration test writes beyond the configured ceiling and asserts the worker is terminated with resource-exceeded telemetry.
- This is a best-effort scratch-directory guard, not a kernel-enforced volume quota. Explicit absolute-path writes outside the redirected temporary directory are not covered; strict filesystem-wide Windows quotas remain open.

## Native-adapter isolation checkpoint (2026-12-14)

Built-in native Rust/C ABI calls now execute in a disposable `spawn` worker by
default. The isolated operation set covers entropy, FLIRT CRC-16, FNV-1a-64,
micro-visor execution, P-Code decompilation, and the optional Rust intent
classifier. Only bounded input bytes/scalars cross into the worker; results
cross back as JSON-safe values and are validated again by the parent before
publication.

The worker uses the existing `WorkerLimits` contract (CPU, wall time, memory,
input, output, file-growth and process ceilings) and existing platform
containment adapters. A worker that exits without an IPC result is detected
immediately instead of waiting for the full wall deadline. A worker failure
quarantines native execution for the lifetime of the parent process and the
public API falls back to the corresponding Python implementation where one
exists. The native backend identity is retained as worker telemetry.

`MORROW_NATIVE_ISOLATION=0` is an explicit development/test escape hatch that
runs the native call in-process and therefore forfeits crash containment. The
default is isolated (`1`). This boundary is not a full security sandbox: the
worker runs with the same OS identity and filesystem/network permissions as
the parent. It does not defend against kernel vulnerabilities, malicious
native code with host-level side effects, or a compromised OS account.
Native intent-classifier test doubles deliberately use the opt-out path so
their in-process fake library remains deterministic.

Benchmarking now batches repeated native entropy/CRC operations inside one isolated worker. Primitive throughput is measured within that worker, while the parent's end-to-end worker elapsed time is recorded separately; process startup is no longer misreported as primitive execution time.

The next verification slice is hosted multi-platform qualification of native
worker success, abnormal exit, timeout, fallback and quarantine behavior,
followed by measurement of process-start overhead and a persistent worker
protocol if the measured overhead is material. Do not optimize away the
process boundary before the crash-isolation and result-integrity gates pass.

## 2026-12-14 implementation increment — snapshot-backed standalone dossier CLI

- [x] Replace the standalone `morrow dossier` CLI's whole-file `_read_cli_input` path with a private disk-backed snapshot built from fixed-size reads.
- [x] Calculate SHA-256 during the copy and verify source device, inode, size, modification time, change time, and copied byte count before exposing the snapshot.
- [x] Provide a bounds-checked exact-range reader over the private snapshot; reject negative, boolean, overflowing, out-of-range, and short reads.
- [x] Construct `BinaryIntelEngine` with only a 64-byte probe prefix and route the dossier's capped string scan through the range reader.
- [x] Add explicit CLI ceilings: 8 GiB maximum target snapshot by default, 2 MiB default string scan (engine cap 16 MiB), and 200 retained strings per category.
- [x] Preserve honest output semantics: `bounded_range_evidence`, exact target size and SHA-256, explicit string-scan coverage, and specialist engines marked as not executed.
- [x] Add CLI integration and snapshot-boundary regressions proving the dossier command does not invoke the legacy whole-file materializer.
- [ ] Continue converting the standalone dossier's specialist evidence producers individually; this CLI path intentionally does not claim the legacy full dossier's decompilation, RTTI, vulnerability, archive, or specialist-engine coverage.


## 2026-12-14 live execution authority

The current source/validation checkpoint and detailed execution queue are maintained in [EXECUTION_RECONSTRUCTION_2026-12-14.md](EXECUTION_RECONSTRUCTION_2026-12-14.md). The prior 72%/68% checkpoint is historical; the live estimate is 75% implementation maturity and 65% proof closure pending the current hosted matrix.

### P0 — Close current reliability and API assurance

- Current source inventory: 41 unique GUI API paths plus root; 11 POST branches and 34 GET branches. Four legacy GET mutation paths are 405 rejection stubs.
- Critical investigation, job and debugger controls now have verified-principal checks; investigations/jobs are owner/tenant bound; state-changing pipeline/cloud-sync/force-exec/debug operations are POST-only.
- API reads are default-deny except public status/capability metadata. Trusted-origin checks run on GET and POST. The complete route-by-route object-ownership, path, schema, resource-budget, cancellation and output-redaction audit remains open.
- The previous full regression run reported 1,276 passed, 4 failed, 6 skipped and 84 subtests in each Python 3.10/3.11/3.12 leg. All four failures were caused by legacy spec fixtures lacking optional `compiled_intent` metadata. Two compatibility fixes are now committed; current hosted CI, ground-truth and iOS workflows are running. Do not close the blocker until they finish green.

### P2 — Qualify the Rust-first natural-language compiler

- The Rust compiler is implemented at `rust_core/src/natural_language_compiler.rs`, with schema-v2 typed plans, a C ABI and an isolated native bridge.
- Rust is the active compiler whenever the native library is available; Python is a compatibility fallback only when native compilation is unavailable.
- Implemented: bounded normalization/tokenization, objective phrases, conjunctions, alternatives, basic negation, clarification flags, target path, format/architecture hints, requested evidence, wall-time/iteration budgets, and static-only/HIL intent separation.
- Remaining: source-span provenance, richer grammar/conditional/scope clauses, explicit input/output/capability budget parsing, complete dependency-edge DAG, broader paraphrase/typo/Unicode/adversarial corpus, held-out objective/slot accuracy and safety false-allow metrics.
- Compiler output is a plan only. Capability dispatch still requires registry, path, scope, authorization and resource-policy validation.

### Deferred-work recovery and exclusion

- Revisit return-value propagation only with ABI-specific call/return fixtures and ground-truth evidence.
- Keep heap lifetime, escaped-pointer identity and conservative interprocedural aliasing as open semantic work; do not reuse unsound legacy heuristics as facts.
- Continue specialist range/stream migrations independently when exact-read, cancellation, coverage and regression contracts are complete.
- Keep the initial source-to-snapshot copy, strict filesystem-wide Windows quotas, full hostile-code sandboxing, Mach-O chained fixups and AArch64 semantic qualification explicitly open.
- No experimental features, speculative engines or feature-flagged research prototypes are admitted to the active execution queue.

### Phase closure

Close the current phase only after the current hosted matrix is green, the full Python regression passes, native/format qualification passes, and the route/NLP proof gaps have an explicit status. A passing subset is partial evidence, not universal validation.

## Rust-first execution update — 2026-12-14

The initial implementation increment is committed. Details and exact limitations are recorded in [the execution reconstruction](EXECUTION_RECONSTRUCTION_2026-12-14.md).

### Completed implementation slice
- Rust deterministic intent compiler added under `rust_core/src/natural_language_compiler.rs`.
- Rust C ABI and isolated native-worker bridge added; existing intent compilation now consults Rust first when available.
- Static data-flow tracing no longer implies runtime execution. Explicit dynamic verbs are required; HIL remains a separate authorization gate.
- Conjunctions, alternatives, negated objectives, ambiguity, static-only constraints and clarification requirements are represented in the typed plan.
- Alternative objectives are blocked from investigation start until operator clarification.
- Standalone Rust HTTP server receives bounded POST intent compilation, stricter localhost Origin parsing, path traversal rejection and 16 MiB bounded target reads.
- Regression tests added across Rust, bridge and workflow layers.

### Remaining work — do not mark phase closed
- The legacy Python GUI still exposes 41 unique API paths and its authentication/object-ownership/resource-consumption review remains open.
- The standalone Rust server is loopback-only and unauthenticated. Origin checks are not an authentication substitute; never expose this server externally.
- The current schema-v2 IR is a bounded intent plan with target, format/architecture hints, evidence requests, and time/iteration budgets; a complete dependency-edge DAG, source-span provenance, and explicit input/output/capability budget parsing remain open.
- Rust native compilation must pass the hosted matrix and a held-out NLP safety corpus before the Python compatibility fallback can be removed.

### Language policy
Rust is the authoritative implementation for new production capabilities and the primary intent compiler whenever the native library is available. Python is limited to compatibility/orchestration glue during migration. Assembly/SIMD is reserved for measured hot paths, not assumed faster by default. No experimental feature work is admitted.

### Legacy GUI P0 security implementation update

The following legacy Python ingress paths now have verified-principal and ownership controls:
- Investigation compile/start require verified authentication; start also requires analyst/lead role and binds the investigation to the authenticated tenant.
- Job status requires verified authentication plus exact owner UID and tenant match.
- Investigation status requires verified authentication and tenant match.
- Pipeline, cloud sync, force-exec and debugger mutations now use POST; old side-effecting GET routes return 405.
- Pipeline jobs carry owner/tenant metadata. Force-exec preserves signed target-bound HIL authorization.
- The workbench prompts for a bearer token and keeps it in page memory only.

The complete 41-path GUI audit remains open for read-route authorization, request budgets, cancellation, path ownership, output redaction and contract parity. See [the execution reconstruction](EXECUTION_RECONSTRUCTION_2026-12-14.md). Do not mark the API phase closed until the full route matrix and hosted regression pass.


### API inventory reconciliation after method migration

The original assessment recorded the baseline distribution before the remediation. Current source contains **41 unique API paths plus the root page**: **11 POST branches and 34 GET branches**. Four GET branches (pipeline, cloud sync, force-exec and debugger) are retained only as 405 rejection stubs; their functional operations are POST-only.


**Owner isolation refinement:** investigation records now store both `owner_uid` and `tenant_id`. Status reads require exact owner and tenant matches, and HIL decisions for API-created investigations require the same verified owner principal. Same-tenant cross-user status access returns 404.


## Reliability closure phase (active)

- [x] Replace blocking browser dialogs for bearer credentials and HIL grants with the in-app modal; preserve cancellation semantics.
- [x] Require an explicit runtime request before suspicious-behavior investigations enter the HIL dynamic-execution stage.
- [x] Add a paired regression proving suspicious-behavior analysis remains static by default.
- [x] Add UI regression assertions for in-app authentication and target-bound grant entry.
- [ ] Re-run all Python-version regression suites and close any new failures.
- [ ] Complete the remaining API read-route authorization, owner/tenant isolation, and resource-budget review.
- [ ] Extend typed Rust intent fields only after the current grammar/adapter contract is stable and covered by held-out corpus tests.

Engineering language policy: Rust is the default for new core capabilities; Python remains a visible migration/compatibility layer; assembly requires measured evidence. See [ENGINEERING_LANGUAGE_POLICY.md](ENGINEERING_LANGUAGE_POLICY.md).

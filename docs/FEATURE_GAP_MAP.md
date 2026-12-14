# Morrow Feature Gap Map

**Baseline:** maintained against the current main branch; consult Git history for the exact revision
**Active work:** writable cgroup delegation and progressive range/stream migration across remaining analysis consumers; native-worker and Windows Job Object qualification are green on the latest hosted workflows. See the latest checkpoints in [ROADMAP_NEXT_WAVE.md](ROADMAP_NEXT_WAVE.md)
**Execution model:** priority-first, difficulty-ordered, dependency-aware, non-linear
**Product constraint:** offline-first and static-only by default; analysed targets are compiled/inspected, never launched as ordinary host processes.

This is the concise feature map. Detailed acceptance criteria, experimental directions, evidence requirements, and the rolling execution loop live in [ROADMAP_NEXT_WAVE.md](ROADMAP_NEXT_WAVE.md).

The expanded rolling programme also maps new experimental features, promotion gates, and the non-absolute implementation workflow in [ROADMAP_NEXT_WAVE.md](ROADMAP_NEXT_WAVE.md).

## 1. Priority map, easiest to hardest within each group

### P0 — Runtime integrity and recoverability

| Order | Missing capability | Difficulty | State | Why it matters |
|---:|---|---|---|---|
| 1 | Runtime health/status contract for completed, partial, blocked, uncertain, and resumable sessions | Medium | Partial | Runtime reports include command diagnostics; controller reports now verify the session event chain, expose unresolved/uncertain command intents, and distinguish resume eligibility from safe replay. |
| 2 | Cooperative cancellation and deadlines across long-running analysis loops | Medium | Partial | Cancellation propagates through ELF/PE/Mach-O parsing, ZIP member decompression, chunked PDF/OLE2 scans, function discovery, recursive disassembly, function analysis, VSA, taint, and memory-dataflow loops. Target reads and preflight hashes are cancellable. Targets up to 256 MiB use a verified in-memory snapshot; larger targets now use a cancellable, SHA-256-verified read-only mmap backed by a private temporary-file snapshot. First small-target range reads now account for full cache materialization and retained allocation; later cached ranges account only for their returned bytes. Unified PE and Mach-O identification now routes structural reads through the immutable snapshot range callback, computes entropy in bounded windows, and avoids copying fat Mach-O slices; standalone non-orchestrator consumers may still pass ordinary in-memory buffers. This avoids retaining a second full-size Python bytes object, but still copies the complete file to temporary storage; windowed/section-level mappings remain open. Final integrity verification remains synchronous; built-in native adapters do not expose cooperative checkpoints but now run in killable bounded workers with parent-enforced deadlines. Custom native adapters remain in-process unless explicitly registered for isolation. |
| 3 | Per-command resource accounting and isolation for parsers/adapters | Medium–Hard | Partial: spawn workers; Linux cgroup v2 memory/process ceilings when a writable delegated hierarchy exists; Windows Job Object process/memory/time limits and cleanup host-qualified on Windows Server 2025 CI; RLIMIT fallback otherwise | Adds bounded input/output IPC, OS memory/process containment where available, CPU/address-space/file limits, parent-enforced deadlines, and atomic fact publication. Windows temporary-scratch growth now has a parent-side polling guard that terminates workers after the configured `file_bytes` ceiling is observed; this is best-effort for the redirected temp directory, not a filesystem-wide quota. Arbitrary absolute-path writes, strict OS-enforced Windows file quotas, and physical-memory guarantees on non-cgroup POSIX hosts remain open. Built-in native FFI calls now run in disposable workers with bounded JSON IPC, process-crash detection, result validation, and process-lifetime quarantine/fallback; this is process isolation, not a full OS security sandbox. |
| 4 | Cross-platform hard cancellation and native-adapter isolation | Hard | Partial: built-in native Rust/C ABI operations (entropy, CRC16, FNV-1a64, micro-visor, P-Code, intent classifier) now execute in a disposable bounded worker by default; POSIX process-group/cgroup and Windows Job Object cleanup apply where available; custom commands remain in-process by default | Native crash/timeout/fallback tests are added; strict Windows filesystem-wide quotas, delegated cgroup setup for service accounts, full hostile-code sandboxing, and non-Windows hard-memory guarantees remain open |

**Already delivered P0 foundation:** durable command-intent/outcome journaling, safe-repeat descriptors, crash-window reconciliation, checkpoint compatibility, target/scope/policy binding, hash-chained events, and command-boundary resume (d9e2324). Cooperative cancellation now records a cancelled result without publishing facts; the command remains eligible for a fresh replay. Exactly-once execution and hard interruption of native calls are not claimed.


### P0 — Large-target scalability and bounded analysis

| Order | Missing capability | Difficulty | State | Why it matters |
|---:|---|---|---|---|
| 1 | Range-backed pattern search in the orchestrator query path | Easy–Medium | Implemented: ASCII, UTF-16LE and wildcard-hex scans use 64 KiB windows, overlap retention, exact context reads and cancellation | Removes a second whole-image regex scan allocation and preserves cross-window matches. |
| 2 | Range-backed dossier evidence generation | Medium | Partial: standalone CLI dossier now uses a verified disk-backed snapshot and bounded range scan; unified orchestrator dossier composes published facts | Remaining specialist evidence producers (decompilation, RTTI, vulnerability, archive and specialist engines) still need independent range-aware contracts and explicit coverage. |
| 3 | Range/stream-backed disassembly and function consumers | Medium–Hard | Partial | Avoids whole-section and whole-image byte copies while preserving address mapping and instruction boundaries. |
| 4 | Range/stream contracts for specialist engines (bytecode, config/crypto, archive, memory dump, PCAP/firmware, correlation) | Hard | Open/partial by engine | Prevents a single large target from multiplying into several full-size buffers. |
| 5 | Eliminate the initial complete source-to-snapshot copy | Very Hard | Open | Requires a platform-qualified immutable snapshot primitive or stronger source locking/version guarantees without weakening target identity. |

Execution remains non-linear: ship isolated range-aware consumers as soon as their exact-read, cancellation, coverage and regression contracts are testable. Do not bypass per-command read/allocation budgets to make a consumer appear range-native.

### P1 — Core semantic correctness and analysis depth

| Order | Missing capability | Difficulty | State | Why it matters |
|---:|---|---|---|---|
| 1 | Runtime symbol interposition and loader-state semantics across formats | Medium–Hard | Partial | ELF x86-64 GOTPCREL/GOTPCRELX instruction fields now correlate to same-symbol dynamic slot candidates; PE32/PE32+ base-relocation fixup sites are parsed. Runtime pointer values, symbol interposition, and Mach-O rebase/bind records remain unresolved. |
| 2 | Dynamic-loader policy parsing: BIND_NOW, DF_BIND_NOW, DF_1_NOW, lazy-binding possibility, GNU_RELRO interaction | Medium | Partial | PT_DYNAMIC eager/lazy policy flags and per-slot GNU_RELRO coverage are implemented; runtime loader state and pointer values remain unknown. |
| 3 | Alias-aware CFG/path-sensitive taint propagation and memory transfer semantics | Hard | Partial | CFG taint now tracks simple constant frame/stack/IP pointer aliases, copies aliases, must-joins identical aliases only, and invalidates caller-saved aliases at calls; heap and path feasibility remain open. |
| 4 | Tail-call, indirect-call/jump, unwind, and exception-edge recovery | Hard | Partial | Improves call graph and control-flow completeness. |
| 5 | PE/Mach-O relocation-backed pointer tables, 32-bit relative-offset tables, and oracle-backed VSA precision | Hard–Very Hard | Partial | PE32/PE32+ base-relocation blocks and file-backed fixup sites are now parsed with bounded budgets; pointer-table reconstruction, Mach-O rebase/bind, 32-bit relative-offset tables, and target-set oracles remain. |
| 6 | AArch64 decoder/lifter/ABI semantics with differential fixtures | Very Hard | Partial | Makes ARM64 support substantive rather than adapter-dependent. |

**Already delivered P1 foundations:** CFG-aware VSA joins; bounded ELF64 x86-64 immutable pointer-table extraction; interprocedural global may-read/write summaries; converged CFG stack deltas for RSP/ESP; relocation-backed GLOB_DAT/JUMP_SLOT GOT slot and PLT-read annotations; PT_DYNAMIC eager/lazy policy classification with per-slot GNU_RELRO coverage; exact x64 67h EIP-relative effective-address support.

### P2 — Reverse-engineering reconstruction

| Order | Missing capability | Difficulty | State | Why it matters |
|---:|---|---|---|---|
| 1 | Dominator/post-dominator, loop, and switch structuring | Medium | Partial | Per-function reports now include dominator/postdominator sets and trees, natural-loop headers/latches/exits, and conservative switch candidates; irreducible SCC and exception-aware structuring remain open. |
| 2 | String/import/API semantic correlation and wrapper summaries | Medium | Partial | Adds explainable program-intent context. |
| 3 | Type and object-layout recovery from dataflow and debug-info oracles | Medium–Hard | Partial | Stack and pointer-object fields remain width-only candidates; scaled indexed operands now emit array-stride/element-size candidates without inventing constant field offsets or source types. Debug-info reconciliation and interprocedural layout merging remain. |
| 4 | Context-sensitive interprocedural data/control summaries | Hard | Partial | Builds whole-program understanding beyond direct global memory effects. |
| 5 | Decompiler semantic equivalence and dependable structured pseudocode | Very Hard | Open | Moves readable approximation toward defensible reconstruction. |

### P3 — Evaluation and autonomous improvement

| Order | Missing capability | Difficulty | State | Why it matters |
|---:|---|---|---|---|
| 1 | Stable ground-truth corpus expansion and reproducible benchmark baselines | Easy–Medium | Partial | Gives every new phase measurable evidence. |
| 2 | Oracle-backed precision/recall for CFG, VSA, taint, function recovery, and types | Medium | Open | Separates real improvements from plausible-looking output. |
| 3 | Calibrated confidence and evidence-quality model | Medium–Hard | Partial | Prevents heuristic candidates from appearing confirmed. |
| 4 | Learning promotion, rollback, drift, and poisoning controls | Hard | Partial | Enables offline improvement without corrupting strategy memory. |
| 5 | Cross-binary strategy selection and budget allocation on held-out binaries | Hard | Open | Learns which analyses work for which binary families. |

### P4 — Product integration and usability

| Order | Missing capability | Difficulty | State | Why it matters |
|---:|---|---|---|---|
| 1 | Unified CLI status, inspect, resume, and diagnostics contract | Easy–Medium | Partial | Makes the runtime operable without internal Python APIs. |
| 2 | Deterministic evidence dossier/report export with provenance and limitations | Medium | Partial | Makes results reviewable and reproducible. |
| 3 | Optional Ghidra/IDA/Rizin differential adapters with version-pinned validation | Medium–Hard | Adapter-only | Adds independent evidence without becoming a hard dependency. |
| 4 | Cross-platform clean installation and developer experience | Medium–Hard | Partial | Makes offline installation reliable on Linux, Windows, and macOS. |
| 5 | Unified analyst workbench for evidence graph, CFG, disassembly, and review | Hard | Open | Provides the primary human review surface. |

## 2. Recent implementation evidence

| Increment | Commit / PR | Local evidence | Hosted CI |
|---|---|---|---|
| Durable command-intent recovery and resume | d9e2324 | Full Python/Rust/package gates | All three workflows passed |
| Interprocedural global memory effects | 4141aa1 | Compiled call/return fixture and evidence-graph integration | Not re-queried in this map |
| CFG stack-delta / RSP normalization | c8924de | Full Python/Rust/package gates, clean wheel, and compiled ELF fixture | Main, ground-truth, and iOS workflows passed |
| ELF64 GOT/PLT slot identity | 52b9481 | Lazy/full-RELRO compiled fixtures and real PLT indirect-read integration | Main, ground-truth, and iOS workflows passed |
| x64 67h/EIP-relative effective address | 9e09a21 | Full local Python/Rust/package gates and clean-wheel compiled ELF fixture | Hosted status not re-queried for this exact commit |
| Mach-O cooperative cancellation | PR #35 / 20db361 | Parser cancellation regression coverage | 19/19 hosted jobs passed |
| Roadmap, cancellable target reads, immutable snapshots and preflight cancellation | PR #38 / bdb325b | Full Python suite: 1,119 passed, 3 skipped, 45 subtests; Rust: 7 passed | Main CI, ground-truth and iOS workflows passed |
| Direct-constructor preflight cancellation | PR #39 / 1ea9e49 | Full Python suite: 1,120 passed, 3 skipped, 45 subtests; Rust: 7 passed | Main CI, ground-truth and iOS workflows passed |
| Bounded cancellable archive/container triage | PR #40 / 6e38e0c | Full Python suite: 1,125 passed, 3 skipped, 45 subtests; Rust: 7 passed | Merged main CI, ground-truth and iOS workflows passed |
| Bounded offline parser fuzz harness | PR #42 / bdc60fe | Full Python suite: 1,131 passed, 3 skipped, 45 subtests; 72 deterministic smoke inputs; 6 dedicated tests; clean wheel build | Merged main CI and ground-truth workflows passed; Atheris campaign not run |
| Reproducible parser seed corpus | PR #43 / 2fac2c2 | 108 deterministic smoke inputs; 13 starter seeds; 8 dedicated tests; clean wheel build | Merged main CI, ground-truth and iOS workflows passed |
| Coverage-guided parser qualification and minimized corpus | PR #44 / c3eebe2 | Atheris 3.1.0: 25,345 runs / 121 seconds, 681 coverage edges, 1,195 features, 241 new units, 68 MiB peak RSS, no crash; minimized to 166 seeds from the initial 13-seed corpus; a 14th named regression seed was added after cross-version replay | Local campaign, 180-input corpus replay, full Python/Rust/package gates; Python 3.10 replay exposed an empty-ZIP-name crash, fixed with a regression seed in PR #45 |
**Large-target snapshot increment (active branch):** the orchestrator now streams preflight SHA-256 for targets above the 256 MiB in-memory cache ceiling, creates a cancellable private temporary-file snapshot, verifies the expected size and hash, and exposes it through a read-only mmap. Main binary-identification, strings, function-index, capability, xref, deep-function, and dossier consumers use the buffer interface. Explicit close releases the mapping and backing file. Six focused tests pass; a 257 MiB sparse-file qualification mapped the complete target at approximately 39 MiB peak process RSS. A real ELF fixture padded to 257 MiB was also parsed and indexed (17 functions recovered) at approximately 63 MiB peak RSS. This is file-backed whole-target mapping, not yet true section/window mapping or a guarantee that every analysis consumer stays within that working set.

## 3. Dependency graph

P0 cancellation, deadlines, and resource accounting lead to trustworthy long-running sessions and recoverable partial results.

P1 relocation/GOT slot identity plus stack and memory facts feed alias-aware taint, indirect call/jump and exception edges, and stronger interprocedural summaries.

P2 dominators/loops, API correlation, and type/object facts feed structured decompilation and analyst-grade semantics.

P3 benchmark corpus feeds oracle precision/recall, then confidence calibration, then learning promotion, rollback, and held-out strategy selection.

P4 CLI diagnostics, dossier export, and adapters feed the analyst workbench.

These arrows are hard dependencies only where the output is consumed by the next capability. Priority labels are not a waterfall.

## 4. Priority-ranked missing capability backlog

Each priority group is internally ordered from easiest to hardest. Difficulty is relative to the current architecture, not a delivery estimate. The queue is deliberately non-absolute: an independent lower-priority slice may ship early when it is small, measurable, and does not weaken a higher-priority invariant.

### P0 - Runtime integrity, cancellation and resource containment

| Difficulty order | Missing capability | Why it remains open | Acceptance evidence |
|---:|---|---|---|
| 1 - Medium | Per-capability memory, recursion, iteration and parser-depth budgets | Wall/CPU/output/fact accounting exists, but peak RSS and every recursive path are not hard-bounded | Deterministic exhaustion, telemetry and no partial authoritative facts |
| 2 - Medium-Hard | Windowed/section-level mappings and parser range APIs | Section-relative reads/chunk iteration are integrated into string extraction (64 MiB cap, 1 MiB chunks, cross-chunk string carry); function indexing, xrefs, VSA and other parsers still use whole-buffer interfaces, and snapshot creation still copies the source | Convert additional parser consumers to range-backed contracts, prove bounded working sets and cancellation, retain hash binding, and measure RSS on real large binaries |
| 3 - Hard | Hard cancellation and containment for synchronous native adapters | Cooperative callbacks cannot interrupt a blocked native call | Isolated worker kill/restart tests, bounded IPC and no partial evidence |
| 4 - Hard | Cross-platform resource qualification for malformed parser inputs | One Linux x86-64 Atheris campaign and the committed replay corpus are an initial baseline, not exhaustive qualification | Repeated format-specific campaigns, retained crash regressions and host/architecture matrix |

### P1 - Binary-format, architecture and data-flow semantics

| Difficulty order | Missing capability | Why it remains open | Acceptance evidence |
|---:|---|---|---|
| 1 - Medium | Mach-O dyld rebase/bind semantics | Load commands and symbols are parsed, but runtime pointer rebasing/binding is not fully modeled | Compiled Mach-O fixtures, opcode edge cases and explicit loader uncertainty |
| 2 - Medium-Hard | PE relocation-to-instruction correlation and pointer-table reconstruction | Base-relocation blocks/fixup sites exist without complete operand correlation or table recovery | Exact instruction-byte/operand fixtures and malformed relocation tests |
| 3 - Hard | Indirect call/jump, unwind and exception-edge recovery | Direct and selected indirect targets are classified; unresolved dispatch and exceptional control flow remain incomplete | Ground-truth indirect targets, unwind metadata fixtures and conservative unresolved states |
| 4 - Hard | Path-sensitive memory taint and heap/alias semantics | Register and memory taint exist, but path feasibility, heap objects and interprocedural aliases are partial | Labelled multi-block source/sink fixtures, loop/join cases and false-positive regression |
| 5 - Very Hard | ARM64 decoder/lifter/ABI and interprocedural semantic parity | x86/x64 remain substantially more mature | Instruction/ABI differential oracle, compiled multi-ABI fixtures and precision report |

### P2 - Reconstruction and analyst-grade explanation

| Difficulty order | Missing capability | Why it remains open | Acceptance evidence |
|---:|---|---|---|
| 1 - Medium | Import/API/string semantic correlation and wrapper summaries | Symbol evidence exists; semantic summaries for wrappers and API families are incomplete | Compiled wrapper fixtures and provenance-linked summaries |
| 2 - Medium-Hard | Dominator/postdominator, loop and switch structuring | CFG recovery exists, but irreducible SCCs and exception-aware structuring remain partial | CFG ground truth across optimized and obfuscated fixtures |
| 3 - Hard | Debug-info-assisted type and object-layout recovery | Offset/layout candidates exist; cross-function layout merging and richer type oracles are missing | DWARF/PDB-backed fixtures and interprocedural layout consistency |
| 4 - Hard | Context-sensitive interprocedural data/control summaries | Current summaries are bounded and mostly context-insensitive | Multi-call-site fixtures, recursion bounds and sound fallback behavior |
| 5 - Very Hard | Dependable structured pseudocode and semantic equivalence | C-like output is an early reconstruction, not a behaviorally equivalent decompiler | Differential semantic tests, explicit unsupported constructs and oracle-backed quality metrics |

### P3 - Empirical accuracy and autonomous improvement

| Difficulty order | Missing capability | Why it remains open | Acceptance evidence |
|---:|---|---|---|
| 1 - Medium | Expand labelled ground-truth corpus across formats, compilers and architectures | Current fixtures cover useful cases but not the breadth needed for stable claims | Reproducible labelled corpus with source-family identity |
| 2 - Medium-Hard | Precision/recall and confidence calibration for function, CFG, VSA, taint and type facts | Benchmarks exist; several capabilities still lack broad oracle-backed metrics | Per-capability confusion matrices, calibration curves and held-out sets |
| 3 - Hard | Learning promotion, rollback, drift and poisoning controls | Offline learning and family-aware evidence are present; automatic promotion must remain separately gated | Oracle-attested promotion, rollback, drift alarms and poisoning tests |
| 4 - Very Hard | Cross-binary strategy selection and budget allocation | Learning signals do not yet prove better plans on unseen binary families | Held-out quality/cost improvement with shadow evaluation and rollback |

### P4 - Product completion and analyst workflow

| Difficulty order | Missing capability | Why it remains open | Acceptance evidence |
|---:|---|---|---|
| 1 - Medium | Unified CLI status, inspect, resume and diagnostics | Core commands exist but operational discoverability is partial | End-to-end CLI tests and recoverable session examples |
| 2 - Medium | Deterministic evidence dossier and report export | Evidence graph exists; polished portable export remains incomplete | Stable schema, provenance links and reproducible report snapshots |
| 3 - Medium-Hard | Optional Ghidra/IDA/Rizin adapters | Adapter-only integration is not a core dependency or a substitute for local analysis | Versioned contracts and graceful absence of external tools |
| 4 - Hard | Cross-platform installation and developer experience | Runtime and native qualification are still uneven across hosts | Clean install/build/test matrix on Linux, Windows and macOS |
| 5 - Hard | Offline analyst workbench | Evidence graph, CFG, disassembly and review need a unified interface | Usability tests, local-only operation and provenance on every view |

## 5. Adaptive implementation plan

### Fast vertical-slice loop

For each increment:

1. Recon the existing implementation and identify the narrowest missing contract.
2. Define what is known, unknown, and explicitly out of scope.
3. Implement one end-to-end slice in the real runtime, not a disconnected prototype.
4. Add a synthetic unit test and, when machine-code semantics change, a compiled static fixture.
5. Add a negative/fail-closed case for malformed, conflicting, or budget-exhausted evidence.
6. Run focused regressions, then the relevant full release gates.
7. Use mstack verification/proof/review/security workflows and gstack QA as additional scrutiny, not as substitutes for tests.
8. Update capability maturity, docs, and evidence.
9. Commit/push the coherent slice, verify hosted CI, and immediately select the next independent high-value slice.

### Non-absolute scheduling rules

- Keep P0 integrity work protected, but allow independent P1/P3/P4 slices to proceed when they do not alter the same state contract.
- Prefer medium slices with measurable acceptance over starting a very-hard architecture project prematurely.
- Split hard work by evidence type, architecture, and consumer interface. Ship partial support honestly.
- Parallelize only across clean ownership boundaries; serialize shared IR, schema, and planner changes.
- Reorder when tests reveal a correctness blocker or a simpler high-impact slice.
- Do not wait for an entire priority group to finish before moving to another group.
- Never promote a heuristic result to authoritative CFG, a confirmed vulnerability, or a resolved runtime pointer without the appropriate evidence.

### Next execution candidates

1. **P0 parser range migration:** convert function indexing and metadata/header parsing to range-backed contracts while retaining explicit table and section limits.
2. **P0 resource accounting:** extend the current wall-time, cooperative CPU-time, and output-size accounting with peak-memory, parser-recursion, and per-capability budgets.
3. **P1 cross-format relocation evidence:** add Mach-O rebase/bind records, PE relocation-to-instruction correlation, and relocation-backed pointer-table reconstruction while preserving loader-dependent uncertainty.
4. **P3 oracle metrics:** expand the benchmark corpus with known stack, GOT/PLT, EIP-relative, VSA, and interprocedural memory ground truth.
5. **P1 taint alias slice:** add one memory-backed source-to-sink path across a CFG join, then broaden to loops and calls.

This ordering is a starting queue, not a fixed sequence. If a smaller independent slice can be verified and shipped sooner, take it.

## 6. Completion criteria

A feature is not done because a module exists. It must be integrated, bounded, observable, fail closed under uncertainty, tested with relevant compiled/static fixtures, documented with honest maturity, and verified by local and hosted gates. Target binaries are never executed as part of ordinary static-analysis validation.


### 2026-12-12 implementation checkpoint

The large-target work has advanced from full-file mmap support to a partial range-access API:
- AnalysisState.read_target_range() provides bounds-checked, budgeted range reads from the verified snapshot.
- AnalysisState.iter_target_chunks() provides bounded chunk iteration with cooperative cancellation.
- String extraction now requests only its existing 2 MiB analysis window.
- True section/window mapping is still open: the verified snapshot and mmap remain full-file, and the other parser consumers still need explicit range contracts.

Validation: **1,146 passed, 3 skipped, 45 subtests passed** under the reforge account; git diff --check passed. Root execution of the same suite caused three unrelated SQLite/web authorization failures, while rerunning those exact tests as reforge passed.


### 2026-12-12 implementation checkpoint — aligned mmap windows

- Large-target read_target_range() now maps only the allocation-granularity-aligned window needed for the requested range, copies the requested bytes, and closes the mapping immediately.
- iter_target_chunks() now routes each chunk through the bounded range reader; it no longer creates or retains a full-file mapping.
- The verified private snapshot is created once and remains the immutable identity boundary. A later explicit legacy full-buffer request promotes that same snapshot to a full mapping instead of rereading the mutable source.
- Snapshot creation still copies the complete target to temporary storage. Most format parsers, function indexing, capability, xref, deep-analysis and dossier consumers still require migration to offset/range-aware interfaces.

Validation: **1,147 passed, 3 skipped, 45 subtests passed**. A 257 MiB padded ELF qualification read first/last ranges and iterated 16 MiB without creating a full-file mmap; peak RSS was **34,940 KiB (~34.1 MiB)**. This measures the range-I/O path, not full parser analysis.


### 2026-12-12 implementation checkpoint — capability resource budgets

The orchestrator now installs a fresh AnalysisResourceBudget for every command. Cooperative cancellation checkpoints, target range/full-byte reads, materialized target bytes, and serialized output are accounted independently. Recursive implementations can use AnalysisState.resource_recursion() to enforce a scoped depth ceiling. Exhaustion is surfaced as BUDGET_EXHAUSTED; partial facts are discarded, budget metrics are retained, and the runtime report labels the capability distinctly. Current defaults are 2M work checkpoints, 512 MiB target reads, 256 MiB materialized bytes, and recursion depth 128 per command. Callers may override all four limits independently for each command ID through the orchestrator/runtime API.

Important limitation: these are cooperative logical budgets. They do not constrain arbitrary Python allocations or forcibly stop synchronous native code. Hard memory/time containment still requires process-isolated workers with OS-level limits.


## OS-enforced capability worker isolation (2026-12-12)

The POSIX analysis path runs built-in static capabilities in fresh spawn
workers. A detached state snapshot is serialized through bounded IPC; the
child reopens and revalidates target bytes, and the parent validates the
complete result before publishing facts. Non-importable or non-serializable
runners fail closed; there is no silent fork fallback. Worker timeout,
resource exhaustion, crash, and cancellation remain distinct outcomes.
Custom/injected commands remain in-process by default to preserve callback
and caller-owned state semantics. Windows and non-POSIX platforms retain the
cooperative path pending equivalent OS resource enforcement. RLIMIT_AS is a
per-process virtual-address-space ceiling, not a cgroup/container memory
guarantee.


### 2026-12-13 update — function-index range migration

The unified function-index and deep-analysis paths now route function code
windows, entry stubs, bounded C-string reads, GOT slots, and hex-view bytes
through the immutable snapshot range reader. Discovery retains its 64 MiB
aggregate / 1 MiB per-function ceilings. ELF header/table parsing and several
other format consumers still use read-only whole-image buffers; initial
snapshot creation still copies the full source to temporary storage. P0
range-native parser migration therefore remains partial.


### ELF parser range reads and VSA pointer-table evidence

The ELF64 x86-64 parser now obtains identification/header fields, program and section headers, dynamic entries, symbol/relocation entries, and PLT scan windows through the validated snapshot range reader. Section-name and symbol string tables remain explicitly bounded materializations under existing parser budgets. The immutable pointer-table builder continues to read only bounded aligned slots and inherits snapshot identity, cancellation, and per-command byte accounting through that same reader. The VSA engine consumes the resulting bounded evidence table; it does not receive a raw image buffer. This does not yet make every ELF consumer or every binary-format parser range-native.


### ELF analyzer range migration — implemented increment (2026-12-13)

The unified binary-identification path now passes the verified snapshot range reader and cancellation callback into ELFAnalyzer. Header and table records are decoded through exact-length bounded reads; interpreter data is capped at 4 KiB; section-name tables at 4 MiB; dynamic/symbol string tables at 16 MiB; and file/section entropy is accumulated from 64 KiB windows over at most 16 MiB. Bytes-only callers remain compatible. Remaining gap: BinaryIntelEngine and several dossier, pattern, disassembly, and downstream analysis methods still retain or consume the whole image. This is parser-level range migration, not complete range-native orchestration.


### 2026-12-13 — fact-composed orchestrator dossier

The orchestrator's final dossier is now composed from already-published, target-bound facts instead of re-running the legacy monolithic `BinaryIntelEngine.get_full_dossier()` over a materialized full target. It records schema version, target identity, scan coverage, command failures, fact-to-command provenance, bounded evidence collections, and explicit limitations. The builder does not call `read_target_buffer()`; it cannot silently convert missing evidence into a negative finding. This is an orchestrator dossier contract, not a replacement for the standalone rich dossier API or all specialist engines.

### 2026-12-13 — range-backed pattern search

The orchestrator smart-query API now supplies the immutable snapshot range reader to BinaryIntelEngine.find_patterns. ASCII, UTF-16LE and wildcard-hex patterns scan in 64 KiB windows with overlap sized to the pattern, so cross-window matches are retained without materializing another whole-image buffer. Match/context bytes are fetched as small exact-length ranges; cancellation is checked between windows. Regression tests cover ASCII/hex/UTF-16LE boundary matches, byte-path equivalence and short-read rejection. Remaining whole-image consumers include portions of dossier generation, disassembly previews, bytecode/config/crypto/archive analysis, memory-dump analysis, PCAP/firmware routines and some cross-correlation helpers. This increment does not eliminate the initial full snapshot or make the dossier globally range-native.


### 2026-12-13 — range-only function indexing, deep analysis and VSA

The unified function indexer now accepts the target's logical size independently of an addressable whole-file buffer. Function indexing and deep-function analysis instantiate it with an empty buffer plus the verified snapshot range reader. The VSA immutable pointer-table path uses the same contract, reading only the ELF magic, bounded structural records and eligible pointer slots. Deep call-site pointer previews now use exact 8-byte range reads rather than slicing an image buffer. Bytes/mmap-based standalone callers remain compatible. This removes whole-file mapping requests from these three orchestrator paths; it does not remove the initial source-to-private-snapshot copy or the whole-buffer dependency in binary identification and legacy standalone engines.


### Range-backed binary identification

The unified `identify_binary` command now probes a bounded 64-byte prefix and passes the verified snapshot range reader plus the logical target size into ELF, PE, and Mach-O metadata parsers. Parser address-space bounds use the complete target size while fixed headers, tables, strings, and entropy samples are fetched through exact-length bounded reads. Fat Mach-O slice validation and PE extended-header probing use the same logical-size/range contract. Bytes-based standalone APIs remain compatible. This removes the orchestrator's unconditional whole-target buffer request for metadata identification; it does not remove the initial verified source-to-snapshot copy, nor does it make non-ELF/PE/Mach-O legacy format handlers range-native.


### Bounded standalone intelligence dossier

`BinaryIntelEngine.get_range_backed_dossier()` provides a separate, explicitly scoped dossier for range-backed targets. It accepts a verified target digest, caps string-scan bytes (maximum 16 MiB) and per-category evidence counts, and reports exact scan coverage and omitted specialist-engine work. It never represents an incomplete prefix as the complete artifact. The legacy `get_full_dossier()` rejects prefix-plus-range instances instead of silently producing truncated size/hash/whole-image specialist results; callers with complete bytes retain the existing rich dossier behavior.

The standalone `morrow dossier` CLI now uses this bounded contract by default. It creates a private disk-backed snapshot in fixed-size chunks while calculating SHA-256, verifies source identity and copied size, and supplies a bounds-checked exact-range reader to `BinaryIntelEngine`. The CLI no longer invokes `_read_cli_input` or materializes the complete target in Python memory for this command. Its default target ceiling is 8 GiB; string scanning defaults to 2 MiB and is configurable up to the engine's 16 MiB cap. The output explicitly identifies bounded evidence and omitted specialist-engine coverage.


### Range-backed ZIP/APK triage

Archive triage now exposes `triage_container_range(read_range, target_size)` for ZIP/APK inputs. A seekable read-only facade services ZIP central-directory and member reads directly from the verified snapshot range API. Member decompression remains chunked and subject to existing per-member, aggregate-uncompressed, entry-count, and compression-ratio budgets. No archive-wide byte buffer is created. Other container formats remain explicitly unsupported by this range entry point and return incomplete-coverage metadata; they do not silently fall back to whole-image reads.


## 2026-12-14 execution reconstruction

See [the full execution reconstruction](EXECUTION_RECONSTRUCTION_2026-12-14.md) for the verified checkpoint, evidence links, API endpoint assessment queue, recovered deferred decisions, and next phase.

**Live estimated project maturity:** 75% implementation; 65% proof/validation closure. These are engineering estimates, not automated metrics. The current main CI, iOS native qualification, and ground-truth corpus workflows are running against `913453f077c13236d622b199a049e934c44fa6e7`; the immediately preceding main CI run exposed four legacy-spec compatibility failures, now fixed in two commits. Do not claim the current matrix is green until the active runs finish.

### Additional P0/P2 execution priorities

- **P0 — API trust-boundary closure:** finish the 41-unique-path GUI API audit. Verified-principal controls, owner/tenant binding for investigations and jobs, and POST-only mutation routes are implemented; route-by-route object ownership, path handling, resource admission, cancellation and output redaction remain. A missing route-local auth check is a review lead until class-wide middleware and deployment context are verified.
- **P2 — Natural-language grammar compiler:** a Rust-first deterministic phrase/clause compiler and schema-v2 typed intent plan are implemented. Rust is authoritative whenever the native compiler is available; Python is a compatibility fallback only when native compilation is unavailable. Expand grammar composition, source-span provenance, budget slots, dependency-edge DAG lowering and held-out objective/slot/safety qualification.
- **Implementation exclusion:** no experimental features or speculative prototypes are admitted to this execution phase. Only capabilities with contracts, regression coverage, resource bounds, and reproducible proof are eligible.


## Rust-first implementation checkpoint — 2026-12-14

Implemented and committed:
- Deterministic bounded Rust natural-language compiler and typed intent plan.
- C ABI plus isolated-worker bridge; Rust is consulted before the legacy Python classifier.
- Static tracing is separated from explicit runtime execution; static-only constraints block dynamic requests.
- Alternative intent requires operator clarification before investigation start.
- Standalone Rust HTTP API gains bounded POST compilation, strict localhost Origin parsing, path traversal checks and bounded target reads.

Still open:
- Full trust-boundary audit of the 41 unique legacy Python GUI API paths, especially investigation/job ownership and resource exhaustion.
- Complete typed dependency DAG, target selector and evidence/budget slots.
- Held-out NLP accuracy and safety false-allow qualification.
- Hosted Rust/Python/platform regression on the final commit.

The standalone Rust server is unauthenticated and loopback-only. Do not expose it to LAN/public networks. The new server's hardening does not establish security of the legacy GUI API.

## Legacy GUI P0 security update

Implemented: verified authentication on investigation compile/start; analyst/lead authorization for start; tenant-bound investigations; owner/tenant-bound background jobs; authenticated owner-only job reads; tenant-protected investigation status; POST-only pipeline, cloud sync, force-exec and debugger controls; 405 on legacy side-effecting GET routes; in-memory-only UI token prompt.

Still open: full route-by-route authorization of the remaining GUI read surface, request/concurrency budgets, cancellation, error redaction and full regression proof. The 41-path audit is not closed.


### API inventory reconciliation after method migration

The original assessment recorded the baseline distribution before the remediation. Current source contains **41 unique API paths plus the root page**: **11 POST branches and 34 GET branches**. Four GET branches (pipeline, cloud sync, force-exec and debugger) are retained only as 405 rejection stubs; their functional operations are POST-only.


**Owner isolation refinement:** investigation records now store both `owner_uid` and `tenant_id`. Status reads require exact owner and tenant matches, and HIL decisions for API-created investigations require the same verified owner principal. Same-tenant cross-user status access returns 404.


## Newly closed regression gaps

- Browser-native blocking credential/grant dialogs have been replaced with in-app modal input. Token entry is password-masked and session-memory-only; HIL grant input is multiline; cancellation does not submit.
- Suspicious-behavior analysis is confirmed static by default. Dynamic HIL gating is entered only when the operator explicitly requests runtime execution.
- New regression coverage checks both sides of that policy and the GUI modal contract.

**Still open:** latest full regression requalification, remaining API read-route assurance, and broader held-out natural-language corpus metrics. The preceding run failed in two regression tests, now remediated; this does not become a pass until the new run completes.

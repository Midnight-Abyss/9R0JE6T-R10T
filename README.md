# Morrow

## Session continuity

- [Start here](CONTINUE_HERE.md) — mandatory fresh-session handoff.
- [Continuity state and resumable queue](docs/continuity/CONTINUE_HERE.md) — current workstream, decisions, blockers and next actions.

## Mission, requirements, roadmap, and training data

- [Product and security research requirements](requirements.md)
- [Engineering and research roadmap](roadmap.md)
- [Training-data policy, schema, and seed corpus](training_data/README.md)

## Engineering roadmap

The engineering plan is maintained outside this overview:

- [Feature gap map](docs/FEATURE_GAP_MAP.md) — priority-ranked gaps, ordered by implementation difficulty.
- [Next-wave roadmap](docs/ROADMAP_NEXT_WAVE.md) — dependencies and non-linear execution rules.
- [Execution reconstruction](docs/EXECUTION_RECONSTRUCTION_2026-12-14.md) — verified status, API assessment queue, NLP grammar compiler plan, and recovered deferred work.
- [GUI API route audit](docs/GUI_API_ROUTE_AUDIT.md) — source-derived route inventory, shared ingress controls, and route-by-route trust-boundary queue.
- Implementation contracts: [stack deltas](docs/STACK_DELTA_ANALYSIS.md), [ELF GOT/PLT](docs/ELF_GOT_PLT_SEMANTICS.md), and [x64 EIP-relative addressing](docs/EIP_RELATIVE_ADDRESSING.md).

[![Morrow CI](https://github.com/Midnight-Abyss/Morrow/actions/workflows/ci.yml/badge.svg)](https://github.com/Midnight-Abyss/Morrow/actions/workflows/ci.yml)
[![Ground-Truth Corpus](https://github.com/Midnight-Abyss/Morrow/actions/workflows/ground_truth_corpus.yml/badge.svg)](https://github.com/Midnight-Abyss/Morrow/actions/workflows/ground_truth_corpus.yml)
[![iOS Native Qualification](https://github.com/Midnight-Abyss/Morrow/actions/workflows/ios-native.yml/badge.svg)](https://github.com/Midnight-Abyss/Morrow/actions/workflows/ios-native.yml)

**Morrow 0.0.1** is an evidence-driven, cross-platform reverse-engineering and binary-security research toolkit. It combines binary-format inspection, function and control-flow recovery, instruction-level data-flow, provenance-aware investigation, and native analysis components.

The distribution and primary commands use the Morrow identity. The unified runtime provides cooperative cancellation, bounded parser and command budgets, integrity-verified target snapshots, persistent investigation checkpoints, and parent-controlled publication of analysis facts. Its final orchestrator dossier is composed deterministically from those published facts, with command provenance, scan coverage, collection ceilings and explicit limitations; it does not rematerialize the target to rerun the legacy monolithic dossier pipeline. Unified function indexing, deep-function analysis and VSA pointer-table extraction now use target-size-aware range-only indexer instances rather than requesting a whole-file mapping; standalone bytes/mmap callers remain compatible. Small-target range reads account for full in-memory cache materialization on the first read and only incremental returned ranges on cache hits. PE and Mach-O identification now pass the immutable snapshot range reader into their structural parsers; headers, tables, section entropy, load commands, code signatures and dyld streams use bounded reads, with explicit symbol-table and entitlement payload ceilings. Built-in capabilities execute in fresh spawn workers with bounded input/output IPC and parent-validated results. Linux uses cgroup v2 memory/process containment when a writable delegated hierarchy is available; Windows Job Object process assignment, configured memory/process/time limits, explicit termination, and kill-on-close are host-qualified on Windows Server 2025 CI. POSIX resource limits and parent-enforced deadlines remain the fallback where hard OS containment is unavailable. Windows file-growth containment is best-effort for redirected temporary scratch, not a filesystem-wide quota. Built-in native FFI operations now run in disposable workers by default; hosted multi-platform qualification is tracked by CI. Custom injected commands remain in-process unless explicitly registered for isolation. Worker descendants are terminated during cleanup. Successful worker results include process peak-RSS telemetry with explicit platform units where supported, alongside cgroup memory/process peaks and event counters when delegated containment is available. Custom injected commands retain the in-process path by default. The internal Python package namespace reverse_forge is retained for import compatibility.

> Morrow is a static-analysis and research tool. A recovered edge, heuristic, or candidate finding is not proof of runtime behavior or exploitability. Dynamic execution and artifact modification remain governed by explicit authorization and safety controls.

## Capabilities

- **Binary and container inspection:** ELF, PE, and Mach-O analysis plus bounded ZIP/APK, PyInstaller, PDF and OLE2 triage, with parser and host-binary qualification coverage. Classic Mach-O LC_DYLD_INFO(_ONLY) rebase, regular-bind and weak-bind opcode streams expose bounded, provenance-bearing fixup evidence; chained fixups and lazy/threaded bind decoding remain explicitly incomplete.
- **Function recovery:** symbol- and heuristic-backed function indexing, disassembly, call-site classification, and boundary confidence.
- **Control-flow recovery:** CFG reachability, invalid successor reporting, direct calls, validated indirect calls, tail calls, and recursive strongly connected components.
- **Intraprocedural data-flow:** x86/x64 register reaching definitions, CFG-aware register analysis, and frame-relative stack-slot tracking.
- **Memory data-flow:** byte-range reaching definitions for frame-relative, absolute, and x64 RIP-relative memory with exact instruction-size evidence; CFG may/must joins, conservative unknown-store clobbering, must-alias stack/global LEA pointer facts propagated across CFG joins only when all predecessors agree, overlap observations, and evidence-only stack layout candidates.
- **Type recovery:** ABI-gated parameter candidates, pointer-use evidence, return provenance candidates, stack-slot observations, object-offset layouts, and must-propagated interprocedural constraints. Candidate evidence is not promoted to confirmed source-language types.
- **Offline learning:** a local SQLite feedback store records integrity-verified command execution outcomes and separately retains independently corroborated Phase-F observations. Cross-binary history can make small, bounded adjustments to future static command ranking; it cannot turn a hypothesis into a fact. Promoted patterns also carry normalized technical feature signatures that can be matched against later evidence to produce advisory analysis priorities.
- **Interprocedural argument provenance:** conservative caller-value to callee-parameter-slot binding over verified internal call edges, with ABI matching and source-instruction provenance.
- **Interprocedural memory effects:** bounded global may-read/write propagation across recovered direct calls, with recursive fixpoint handling, local-only stack effects, and explicit unknown external/indirect callees.
- **Evidence-backed stack deltas:** CFG-joined RSP/ESP and RBP/EBP deltas normalize stack-pointer-relative accesses only when predecessor paths agree; dynamic allocation and conflicting joins remain unknown.
- **ELF GOT/PLT slot identity:** GLOB_DAT/JUMP_SLOT relocations annotate GOT slots and PLT indirect reads with symbol and binding metadata; runtime loader values and binding policy remain unknown.
- **Bounded ELF metadata indexing:** the unified ELF64 indexer caps section/symbol string-table materialization (4 MiB section names, 16 MiB per symbol string table, 32 MiB aggregate) and decoded section/symbol names (1 KiB / 4 KiB); budget exhaustion invalidates partial indexes and is reported explicitly.
- **Function summaries:** bounded parameter-to-return and nested call-return provenance for supported x86-64 ABIs, with per-return-site evidence and explicit path-dependent or unresolved results.
- **Security triage:** source/sink context, taint tracking, memory API call-site analysis, and evidence-gated vulnerability candidates.
- **Integrated static taint review:** bounded UIL-based CFG may-taint joins with linear fallback, two summary passes, CWE-tagged candidate flows, and evidence-graph provenance; no runtime execution or branch-feasibility claim.
- **Integrated value-set analysis:** bounded x64 strided-interval analysis with CFG register-state joins and conservative loop widening, explicit unresolved-transfer reporting, and indirect target candidates checked against recovered code structure. Candidates remain heuristic; no speculative target is promoted into the verified CFG or call graph.
- **Native delivery:** Rust core and C ABI fallback/reference paths, with explicit backend identity and integrity checks.
- **Evidence and release engineering:** deterministic reports, provenance, regression fixtures, native build qualification, and supply-chain verification. The morrow benchmark command measures first and repeated unified static-analysis runs and exports reproducible JSON with explicit cache limitations.

## Analysis guarantees and boundaries

Morrow distinguishes recovered facts, static evidence, heuristics, and unresolved candidates.

| Analysis | Current behavior | Important boundary |
| --- | --- | --- |
| Direct call | Accepted when the decoded target equals a recovered function entry | Does not prove the call executes |
| Indirect call | Accepted only when the target is validated as a recovered function entry | Executable addresses without a function boundary remain candidates |
| Register data-flow | CFG reaching definitions for supported x86/x64 analysis | Partial-register, path-feasibility, and memory alias semantics remain limited |
| Stack data-flow | Frame-relative stack-slot reaching definitions | Dynamic stack normalization and arbitrary pointer aliasing are not inferred |
| Memory data-flow | Byte-level CFG may/must reaching definitions for RBP/EBP-relative, proven RSP/ESP-relative, absolute, x64 RIP-relative, and x64 67h EIP-relative memory; relocation-backed ELF64 GOT/PLT slot identities (exact instruction VA and encoded length required); CFG-joined must-alias LEA/copy/add/sub stack and global pointer facts when all predecessors agree; overlap-aware alias observations | RSP-relative accesses are normalized only with converged CFG stack-delta evidence. ELF64 x86-64 GLOB_DAT/JUMP_SLOT GOT slots and PLT indirect reads are annotated from relocation metadata; runtime pointer values, symbol interposition, GOTPCREL instruction-relocation mapping, heap lifetime, escaped-pointer identity, and inferred C field types remain unresolved. x64 EIP-relative addressing with the 67h address-size override is supported when exact instruction bytes and length are available. A bounded interprocedural may-global read/write summary now propagates across recovered direct calls; stack-frame effects stay local and unknown external/indirect calls remain unknown |
| Interprocedural arguments | SysV AMD64 and Windows x64 register arguments when both functions share an explicit ABI and call-site reaching definitions are available; AAPCS64 register mapping is accepted only with upstream-provided reaching-definition evidence | Stack arguments, custom conventions, variadic details, and unverified targets remain unresolved |
| Return values | x86-64 RAX definitions at decoded return sites; direct parameter dependencies and bounded nested-call composition | Requires explicit supported ABI and unique CFG reaching definitions; semantic use and runtime feasibility are not proven |
| Interprocedural return summaries | x86-64 RAX return-site definitions; direct parameter dependencies and bounded composition through verified internal calls | Requires explicit supported ABI and unique CFG reaching definitions; does not prove semantic use, runtime feasibility, or taint |
| Taint | The unified runtime lifts bounded x64/Win64, ARM64, and MIPS function traces to UIL, computes bounded parameter summaries, and emits source-to-sink review candidates into the evidence graph | CFG may-taint joins are conservative and do not evaluate branch predicates/path feasibility; unsupported ABIs and unresolved calls remain gaps; no candidate is a confirmed vulnerability |
| Value-set analysis | DatalogVSAEngine runs on bounded x64 CFG blocks where available, with register-state joins and conservative loop widening; functions without CFG use linear fallback; validate_value_set_targets cross-checks candidates against recovered executable sections, functions, CFG blocks, and instructions | ELF64 read-only and verified GNU_RELRO 8-byte pointer tables with limited static relocation resolution; no branch-feasibility proof, PE/Mach-O tables, 32-bit relative-offset tables, or runtime table reads; structural matches remain heuristic and never become authoritative CFG/call edges |

Unknown calling conventions are not silently mapped to a default ABI by the interprocedural analysis. A missing definition, ambiguous reaching definitions, or unverified indirect target is reported as unresolved or ambiguous rather than promoted to a definite flow.

## Resource isolation and large-target I/O

Morrow applies cooperative command budgets and, for built-in POSIX capabilities, isolated worker processes with parent-validated results. Large targets use verified snapshots, section-relative reads, and bounded chunk iteration. String extraction scans file-backed sections up to a 64 MiB per-command cap rather than stopping at the first 2 MiB. Unified capability correlation now consumes the parsed import table and bounded string facts directly, emitting explicit capability_scan completeness metadata. Unified cross-reference extraction reads a validated 512-byte entry-point window and bounded target previews, emitting xref_scan scope/status without constructing a whole-target engine. VSA memory-table construction and several standalone parser consumers still include whole-buffer paths. Isolation and memory behavior remain platform- and adapter-dependent; see [the runtime resource model](docs/RUNTIME_RESOURCE_MODEL.md) for limits and known gaps.

## Local learning and offline operation

Morrow keeps its learning ledger in local SQLite storage. Execution reliability signals and validated cross-binary pattern observations are stored separately; learning can influence advisory command priority but cannot create evidence, rewrite findings, or execute targets. The ledger's source-family and oracle-evaluation safeguards, migration behavior, and trust boundaries are documented in [local learning and adaptive planning](docs/LOCAL_LEARNING.md).

## Autonomous session persistence and resume

The unified investigation controller stores integrity-checked checkpoints and a hash-chained event journal locally. Resume revalidates target identity, command descriptors, and execution policy; unknown command behavior is not automatically replayed. See [autonomous investigation sessions](docs/AUTONOMOUS_SESSIONS.md) for the persistence contract and failure-recovery boundaries.

## Cross-binary pattern reuse

Validated patterns can inform later static-analysis planning through bounded, provenance-aware similarity matching. Retrieval is advisory, excludes the current target from its own training results, and cannot promote a candidate finding. See [local learning and adaptive planning](docs/LOCAL_LEARNING.md).

## Supported platforms

The repository maintains host-specific native build and qualification workflows for:

- Linux x86-64
- Windows x86-64
- macOS x86-64 and ARM64
- iOS device and simulator ARM64 native-library integration

Binary-format parsing and deep function-analysis support are not identical across every format and architecture. The ground-truth workflow validates ELF, PE, and Mach-O fixtures on their respective host runners; individual analyzers may have narrower architecture or metadata requirements. Consult the capability and validation documents before treating a platform/parser combination as fully supported.

## Installation

Python 3.10 or newer is recommended.

~~~bash
git clone https://github.com/Midnight-Abyss/Morrow.git
cd Morrow

python -m venv .venv
# Linux/macOS
source .venv/bin/activate
# Windows PowerShell
# .venv\Scripts\Activate.ps1

python -m pip install --upgrade pip
python -m pip install -e ".[all]"
~~~

The Rust native core is built and selected according to the project's native-backend policy. A pure-Python reference path and C fallback are also available where supported. Check diagnostic output rather than assuming which backend is active.

## Quick start

~~~bash
# Inspect available commands
morrow --help

# Inspect local tool availability
morrow detect-tools

# Run the authorized analysis pipeline against a local binary
morrow pipeline -i ./sample --autonomy 2 --output-md report.md --output-json report.json

# Inspect ELF or Windows PE metadata
morrow elf-audit -i /bin/ls
morrow win-audit -i ./sample.exe
~~~

Use only binaries you own or are explicitly authorized to assess. Review the generated scope, evidence, limitations, and provenance before relying on a finding.

## Development and testing

~~~bash
# Python regression suite
python -m pytest -q

# Rust core
cargo test --manifest-path rust_core/Cargo.toml --locked

# Targeted control-flow and interprocedural analysis
python -m pytest -q \
  tests/test_phase_t_control_flow_recovery.py \
  tests/test_phase_u_interprocedural_dataflow.py \
  tests/test_phase_v_interprocedural_summaries.py \
  tests/test_phase_w_memory_dataflow.py \
  tests/test_phase_x_type_recovery.py \
  tests/test_phase_y_local_learning.py \
  tests/test_investigation_intelligence.py

# Native build / formatting checks
cargo check --manifest-path rust_core/Cargo.toml --locked
git diff --check

# Deterministic parser mutation smoke (no optional dependency)
python scripts/fuzz_binary_parsers.py --smoke

# Create the deterministic starter corpus (does not overwrite existing corpus entries)
python scripts/fuzz_binary_parsers.py --seed-corpus tests/fuzz_corpus

# Replay the committed minimized corpus without optional dependencies
python scripts/fuzz_binary_parsers.py --replay-corpus tests/fuzz_corpus

# Optional coverage-guided parser fuzzing
pip install ".[fuzz]"
python scripts/fuzz_binary_parsers.py tests/fuzz_corpus -max_total_time=120 -timeout=3 -rss_limit_mb=1024
~~~

The deterministic parser harness is bounded to 8 MiB per input (1 MiB for ELF) and 4,096 cooperative parser checkpoints. The committed corpus contains 180 inputs: 166 coverage-minimized Atheris seeds plus 14 named synthetic/compiled fixtures, including a cross-version empty-ZIP-name regression. The 117-case mutation smoke and full corpus replay run without optional packages. A first 120-second Atheris campaign completed 25,345 executions, discovered 681 coverage edges and 1,195 features, added 241 units before corpus minimization, and peaked at 68 MiB RSS without a crash. This is one Linux x86-64 campaign, not proof of exhaustive safety or cross-platform coverage; see [the qualification record](docs/PARSER_FUZZ_QUALIFICATION.md).

The CI workflows additionally qualify clean Python distributions, native artifacts, real host-compiled ELF/PE/Mach-O fixtures, release provenance, and iOS device/simulator integration.

## Architecture map

| Component | Responsibility |
| --- | --- |
| reverse_forge/analysis_orchestrator.py | Analysis command registry, worker supervision, target range I/O, workflow orchestration, CFG and intra-function data-flow integration |
| reverse_forge/capability_worker.py | POSIX/Windows worker process limits, bounded JSON result transport, timeout/resource-exhaustion reporting, and explicit peak-RSS telemetry where platform units are known |
| reverse_forge/whole_binary_function_indexer.py | Binary mappings, function indexing, disassembly and per-function analysis |
| reverse_forge/control_flow_recovery.py | Evidence-aware call graph, CFG summaries, tail calls and recursive SCCs |
| reverse_forge/interprocedural_dataflow.py | ABI-aware caller argument provenance over verified call edges |
| reverse_forge/interprocedural_summaries.py | Return-site summaries and bounded nested-call return provenance |
| reverse_forge/memory_dataflow.py | CFG-aware byte-level memory reaching definitions, conservative alias observations and stack layout candidates |
| reverse_forge/type_recovery.py | Evidence-gated parameter/return candidates, object-offset layouts, and interprocedural type constraints |
| reverse_forge/local_learning.py | Offline SQLite execution priors, validated pattern signatures, cross-binary retrieval and integrity checks |
| reverse_forge/investigation_intelligence.py | Advisory pattern-similarity feedback in adaptive static command planning |
| reverse_forge/dataflow_engine.py | Call-graph and source/sink context graph |
| reverse_forge/fine_grain_taint_engine.py | Instruction-level register and memory taint tracking |
| reverse_forge/native_rust_bridge.py | Native backend selection, ABI checks, bounded worker dispatch, parent-side result validation, crash quarantine and Python fallback |
| rust_core/ | Rust native implementation and C ABI surface |
| tests/ | Regression, differential, native and ground-truth qualification |

## Security and design documentation

- docs/SECURITY_MODEL.md — authorization boundaries and fail-closed security controls.
- docs/CAPABILITY_MATRIX.md — capability status and known limitations.
- docs/ANALYSIS_VALIDATION.md — differential and ground-truth validation.
- docs/SECOND_PASS_AUDIT.md — forensic audit findings and engineering notes.

## Project status

Morrow is currently version **0.0.1**. The repository is under active development; capability depth varies by binary format, architecture, ABI, and host platform. Treat findings as evidence-backed static-analysis results, not proof of runtime behavior or exploitability. Use the capability matrix and validation records to check the maturity and limitations of a specific analysis path. CI and platform qualification workflows provide the current verification state; historical local test counts are intentionally kept out of this overview.


### Bounded function discovery

Whole-binary function discovery is constrained to 64 MiB of disassembly input, 1 MiB per candidate function, and 10,000 processed candidates per run. Its function_scan result reports whether discovery completed or was bounded-partial, along with bytes scanned and candidate counts. Large targets are read through the verified read-only target mapping; this is demand-paged virtual mapping, not a promise that every parser allocation is range-backed.


### VSA memory-image resource boundary

The unified VSA memory-image path accepts ELF targets up to 512 MiB and uses the
verified read-only mmap snapshot path for large inputs, avoiding a second
target-sized Python byte-string allocation. ELF metadata parsing and immutable
pointer-table extraction retain independent parser and table budgets. This is
not yet a fully range-native ELF parser; see
docs/RUNTIME_RESOURCE_MODEL.md for the exact limitations.


### Investigation evidence scope

Investigation stages that use bounded prefixes now record the exact input
coverage in analysis_scopes and exported deliverables. Prefix-limited results
are identified as partial, carry reduced confidence where appropriate, and
must not be interpreted as proof that unscanned portions contain no findings.
The original target digest is kept separate from the digest of a prefix passed
to a legacy analysis component.


### CLI input safety

Legacy whole-file CLI commands enforce a 256 MiB materialization ceiling and
reject files that change during the read. Larger artifacts should use the
streaming/range-aware workflows or unified orchestrator; the ceiling is not a
peak-RSS guarantee.


### Isolated worker resource evidence

Worker outcomes preserve telemetry for success, cancellation, timeout, containment
failure, abnormal exit and OS resource termination. Reports distinguish a hard
cgroup-v2/Windows Job Object memory limit from a POSIX RLIMIT_AS virtual-address
space limit; the requested byte ceiling is not presented as an RSS guarantee.
Peak-memory values unavailable after forced termination remain explicitly
unavailable. Failed workers never publish partial facts.


### VSA and immutable-image scan controls

The unified x64 VSA path propagates cancellation through CFG normalization,
reachability, SCC discovery and the dataflow worklist. Each function is limited
to 10,000 instructions, 50,000 relation facts and 128 Datalog fixed-point
iterations. The immutable ELF pointer-table scan also checks cancellation
between sections and every 256 slots; its existing byte and entry ceilings
remain in force. VSA reports expose instruction, relation and iteration
counters, and a budget-exhausted function is skipped rather than yielding a
partial authoritative target set.


### In-process memory observations

On Linux, each analysis command samples current process RSS at command entry,
cooperative cancellation checkpoints and command exit. Results expose the
largest observed sample, sample count and method. An optional
max_command_rss_bytes run setting (16 MiB–64 GiB) applies to in-process
commands and aborts fact publication when a sampled value exceeds the threshold.
Isolated workers report their own peak-RSS/containment metrics and use the
separate WorkerLimits memory policy. This is a cooperative observed
ceiling, not a continuous peak monitor or an OS-enforced memory limit; brief
spikes between checkpoints may be missed. Other platforms report RSS sampling
as unavailable rather than substituting an incomparable process high-water
counter. Use isolated workers with OS-level limits for hard containment.


The unified metadata-identification command disables the legacy 2 MiB eager
string pass. Its dedicated section-aware chunk scanner is the single source of
string facts in that workflow, avoiding duplicate materialization and keeping
string-scan scope explicit. Standalone BinaryIntelEngine callers retain the
legacy eager-string behavior by default.


### Archive triage coverage semantics

ZIP reports expose analysis_complete alongside encrypted-member, member-read-error and inspection-truncation counts. A false value means some archive content was not inspected; it is not a clean bill of health. CRC/decompression failures are isolated per member so later entries can still be triaged. Encrypted entries are reported as uninspected. Archive members are never extracted to the host filesystem by this triage path.


### Range-backed function indexing

The unified function-index and deep-analysis commands read executable code
windows and related small evidence ranges through the SHA-256-verified target
snapshot. Function discovery is capped at 64 MiB total and 1 MiB per function;
range reads retain cancellation and per-command byte accounting. ELF metadata
header/table parsing still uses the read-only buffer interface, and creating
the immutable snapshot still copies the source to temporary storage. This is a
bounded migration, not a claim that every parser is fully streaming.


### ELF and VSA range-backed evidence

The ELF64 x86-64 indexer now reads structural records and bounded PLT evidence through the verified snapshot range reader. String tables remain capped materializations. Immutable pointer-table construction reads bounded slots, and VSA receives only the resulting evidence map—not the target image. Other parser paths still require range-native migration.


### Bounded ELF snapshot parsing

The unified binary-identification path now supplies the verified snapshot range reader to the ELF analyzer. ELF headers, program/section records, dynamic entries, symbol records, interpreter strings, and entropy samples use validated exact-length reads; section entropy is sampled in 64 KiB windows. Section-name tables are capped at 4 MiB, dynamic/symbol string tables at 16 MiB, and interpreter strings at 4 KiB. Bytes-only callers remain supported. This reduces secondary parser materialization but does not remove the unified engine's existing whole-target addressability or the initial verified snapshot copy.


### Range-backed pattern search

The orchestrator's read-only smart-query API now supplies the verified snapshot range reader to binary pattern search. ASCII, UTF-16LE and wildcard-hex searches scan in 64 KiB windows with bounded overlap, preserving matches across chunk boundaries and reading only the match/context bytes needed for evidence. Exact-length range results are validated and cancellation is checked between chunks. Existing bytes-only callers remain supported. This does not make every dossier generator or BinaryIntelEngine consumer range-native.


### Range-backed binary identification

The unified `identify_binary` command now probes a bounded 64-byte prefix and passes the verified snapshot range reader plus the logical target size into ELF, PE, and Mach-O metadata parsers. Parser address-space bounds use the complete target size while fixed headers, tables, strings, and entropy samples are fetched through exact-length bounded reads. Fat Mach-O slice validation and PE extended-header probing use the same logical-size/range contract. Bytes-based standalone APIs remain compatible. This removes the orchestrator's unconditional whole-target buffer request for metadata identification; it does not remove the initial verified source-to-snapshot copy, nor does it make non-ELF/PE/Mach-O legacy format handlers range-native.


### Bounded standalone intelligence dossier

`BinaryIntelEngine.get_range_backed_dossier()` provides a separate, explicitly scoped dossier for range-backed targets. It accepts a verified target digest, caps string-scan bytes (maximum 16 MiB) and per-category evidence counts, and reports exact scan coverage and omitted specialist-engine work. It never represents an incomplete prefix as the complete artifact. The legacy `get_full_dossier()` rejects prefix-plus-range instances instead of silently producing truncated size/hash/whole-image specialist results; callers with complete bytes retain the existing rich dossier behavior.

The `morrow dossier` CLI now uses this bounded path by default. It streams the source into a private temporary snapshot while calculating SHA-256, verifies source identity before/after the copy, and serves exact range reads from that snapshot. It retains only a 64-byte format-probe prefix plus the configured string-scan window in memory; the default target ceiling is 8 GiB and the default string scan is 2 MiB. Use `--max-target-bytes`, `--max-string-bytes` (up to 16 MiB), and `--max-strings-per-category` to tune the explicit bounds. The result is labelled `bounded_range_evidence`; specialist engines are not run and absence of findings outside the scanned window is not asserted.


### Range-backed ZIP/APK triage

Archive triage now exposes `triage_container_range(read_range, target_size)` for ZIP/APK inputs. A seekable read-only facade services ZIP central-directory and member reads directly from the verified snapshot range API. Member decompression remains chunked and subject to existing per-member, aggregate-uncompressed, entry-count, and compression-ratio budgets. No archive-wide byte buffer is created. Other container formats remain explicitly unsupported by this range entry point and return incomplete-coverage metadata; they do not silently fall back to whole-image reads.


## Continuous integration and release gates

Morrow's CI is split into four workflows: hardened regression and native qualification, compiled ground-truth corpus, iOS device/simulator qualification, and tagged release assembly. The hardened workflow gates release-evidence generation on the Python regression matrix and package/native checks. See [CI and verification strategy](docs/TEST_STRATEGY.md) and [release process](docs/RELEASE_PROCESS.md) for exact coverage and failure handling.

### Native adapter isolation

Built-in Rust/C ABI operations (entropy, CRC16, FNV-1a64, micro-visor,
P-Code, and the optional intent classifier) run in a disposable resource-limited
worker by default. Only bounded inputs and JSON-safe results cross the process
boundary. Worker crashes, timeouts, and invalid responses quarantine native
execution for the remainder of the parent process; supported operations fall
back to their Python reference implementation.

Set `MORROW_NATIVE_ISOLATION=0` only for controlled development/testing. This
disables crash containment. Direct calls to low-level `ensure_compiled()` or
`_validate_abi()` also execute in the calling process and are intended only for
controlled developer diagnostics. The worker shares the current user's OS
identity and is not a complete filesystem/network security sandbox. See
[the runtime resource model](docs/RUNTIME_RESOURCE_MODEL.md) for enforcement
details and limitations.

## Rust-first intent compilation

Morrow's intent compiler now uses the native Rust grammar implementation when the Rust shared library is available. The bounded compiler produces an explainable typed investigation plan; it does not generate or execute arbitrary code.

The standalone Rust Web Studio exposes `POST /api/intent/compile` with a `text/plain` request body and a maximum 4 KiB intent. It returns objectives, policy flags, ambiguity/clarification state and registry-backed capability identifiers. Static analysis is the default; explicit dynamic execution requires separate HIL authorization.

**Security boundary:** the standalone Rust server binds to loopback and does not implement user authentication or tenant authorization. Do not expose it to a LAN or public interface. This does not replace the separate security review of the legacy Python GUI API.

See [the execution reconstruction](docs/EXECUTION_RECONSTRUCTION_2026-12-14.md) for implementation status, tests and remaining work.

## Workbench authentication and protected operations

Investigation compilation, investigation execution, pipeline jobs, cloud synchronization, debugger controls and force-exec require a verified bearer token. The workbench prompts for the token and retains it only in page memory. Job and investigation status responses are restricted to the authenticated owner and tenant. State-changing pipeline, cloud-sync, debugger and force-exec actions use POST; the former GET action routes return 405.

The standalone Rust Web Studio remains a separate loopback-only, unauthenticated development surface. Do not expose it to LAN/public networks. See [the execution reconstruction](docs/EXECUTION_RECONSTRUCTION_2026-12-14.md) for remaining API assurance work.


## Engineering policy

- [Rust-first engineering language policy](docs/ENGINEERING_LANGUAGE_POLICY.md)
- [Execution reconstruction and proof status](docs/EXECUTION_RECONSTRUCTION_2026-12-14.md)

## Native Android manifest and resource analysis

The Rust CLI provides bounded Android binary XML and resource-table inspection:

~~~bash
cargo build --release --manifest-path rust_core/Cargo.toml --bin morrow-rs

# Decode a raw AndroidManifest.xml or extract it from an APK
rust_core/target/release/morrow-rs axml-decode app.apk

# Inspect resources.arsc or extract it from an APK
rust_core/target/release/morrow-rs arsc-decode app.apk

# Resolve manifest resource IDs and decode referenced XML policy files
rust_core/target/release/morrow-rs apk-security app.apk
~~~

The APK security command links the manifest, resources.arsc, and referenced compiled XML resources. It reports network-security domains, cleartext policy, trust-anchor declarations, backup and device-transfer rules, plus unresolved resource IDs. The Python ArchiveContainerTriageEngine exposes this output as android_resource_analysis and records resource-table validity and resolved XML counts in bundler_metadata.

The resource-table parser currently resolves simple values in the default configuration. Non-default configurations and complex/bag entries are counted and skipped explicitly; duplicate central-directory names are rejected. ZIP64 and multi-disk archives are currently rejected by this safety check. A structurally valid table is not proof that every resource was resolved. This is static configuration analysis, not Android runtime testing or a vulnerability verdict. See docs/REAL_BINARY_ACCEPTANCE_2026-12-14.md for official F-Droid and supplementary APK validation evidence and limitations.

### Android DEX analysis

The DEX analyzer validates bounded DEX structures and checksums, resolves class/method metadata, and reports conservative Dalvik control-flow statistics. It is not yet a Java/Kotlin decompiler.

~~~bash
rust_core/target/release/morrow-rs dex-analyze classes.dex
rust_core/target/release/morrow-rs apk-security app.apk
~~~

APK analysis inspects up to 16 conventional multidex entries (64 MiB each, 128 MiB aggregate). The Python ArchiveContainerTriageEngine exposes per-DEX results as android_dex_analysis and aggregate DEX counts in bundler_metadata. It also reports bounded invoke-reference counts, a security-relevant API-reference inventory, and preliminary lexical register def-use counts. Register metrics are explicitly not SSA or CFG-aware reaching-definitions analysis; API references are not reachability or vulnerability findings. See [the DEX phase evidence and limitations](docs/ANDROID_DEX_ANALYSIS_2026-12-15.md). APK mutation, DEX rewriting, signing and install/runtime validation are not implemented; see [the Android patching capability boundary](docs/ANDROID_PATCHING_LIMITATIONS.md).

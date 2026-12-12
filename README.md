# Morrow

## Engineering roadmap

The priority-ranked capability gap map, easiest-to-hardest ordering within each priority group, and adaptive implementation programme are documented in [docs/FEATURE_GAP_MAP.md](docs/FEATURE_GAP_MAP.md). The expanded missing-capability and experimental-feature queue, including dependencies, non-linear execution rules, and quality gates, is maintained in [docs/ROADMAP_NEXT_WAVE.md](docs/ROADMAP_NEXT_WAVE.md). The plan is deliberately non-linear: it advances independently shippable features as soon as their dependencies and quality gates are satisfied. Implementation contracts: [stack deltas](docs/STACK_DELTA_ANALYSIS.md), [ELF GOT/PLT](docs/ELF_GOT_PLT_SEMANTICS.md), and [x64 EIP-relative addressing](docs/EIP_RELATIVE_ADDRESSING.md).

[![Morrow CI](https://github.com/Midnight-Abyss/9R0JE6T-R10T/actions/workflows/ci.yml/badge.svg)](https://github.com/Midnight-Abyss/9R0JE6T-R10T/actions/workflows/ci.yml)
[![Ground-Truth Corpus](https://github.com/Midnight-Abyss/9R0JE6T-R10T/actions/workflows/ground_truth_corpus.yml/badge.svg)](https://github.com/Midnight-Abyss/9R0JE6T-R10T/actions/workflows/ground_truth_corpus.yml)
[![iOS Native Qualification](https://github.com/Midnight-Abyss/9R0JE6T-R10T/actions/workflows/ios-native.yml/badge.svg)](https://github.com/Midnight-Abyss/9R0JE6T-R10T/actions/workflows/ios-native.yml)

**Morrow 0.0.1** is an evidence-driven, cross-platform reverse-engineering and binary-security research toolkit. It combines binary-format inspection, function and control-flow recovery, instruction-level data-flow, provenance-aware investigation, and native analysis components.

The distribution and primary commands use the Morrow identity. The unified runtime provides cooperative cancellation, bounded parser and command budgets, integrity-verified target snapshots, persistent investigation checkpoints, and parent-controlled publication of analysis facts. Built-in POSIX capabilities execute in isolated worker processes with CPU, address-space, file-growth, wall-clock, and serialized-output limits. Custom injected commands retain the in-process path by default. The worker implementation currently uses fork; see the resource isolation and large-target I/O section for its platform and embedding limitations. The internal Python package namespace reverse_forge is retained for import compatibility.

> Morrow is a static-analysis and research tool. A recovered edge, heuristic, or candidate finding is not proof of runtime behavior or exploitability. Dynamic execution and artifact modification remain governed by explicit authorization and safety controls.

## Capabilities

- **Binary and container inspection:** ELF, PE, and Mach-O analysis plus bounded ZIP/APK, PyInstaller, PDF and OLE2 triage, with parser and host-binary qualification coverage.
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

The analysis orchestrator enforces command-level cooperative budgets for CPU
time, wall time, serialized output, fact count, and recovered instruction count.
Built-in capabilities on POSIX additionally run in isolated worker processes.
The parent process validates the returned JSON envelope and output size before
publishing any facts. Worker timeout, cancellation, resource exhaustion, and
failure are distinct outcomes; incomplete worker facts are discarded.

Worker defaults are 120 seconds of CPU time, 150 seconds of wall time, 1 GiB
of additional address-space allowance above the worker's inherited baseline,
16 MiB of serialized output, and 64 MiB of file growth. The orchestrator
configures the worker CPU and wall limits from the active command budget and
uses the configured command output ceiling. OS limits are applied with
RLIMIT_CPU, RLIMIT_AS, and RLIMIT_FSIZE; these are process limits, not
cgroup/container guarantees. In particular, RLIMIT_AS limits virtual address
space rather than physical resident memory.

The current POSIX worker uses fork. Forking a multithreaded host process can
deadlock or interact poorly with native libraries, so this implementation
should not yet be treated as safe for every GUI or embedded runtime. Windows
and non-POSIX environments use the cooperative execution path. Custom or
injected commands also remain in-process unless explicitly registered for
isolation, preserving callback and caller-owned state semantics. A spawn-based
worker transport and stronger platform-specific memory containment remain
future work.

For target I/O, Morrow creates a private, SHA-256-verified snapshot. Small
targets (up to 256 MiB) use the in-memory cache. Large targets use aligned,
short-lived mmap windows for bounded range reads; each requested range is
copied out and its mapping is closed immediately. Chunk iteration does not
retain a full-file mapping. Legacy whole-buffer consumers can explicitly
promote the verified snapshot to a full-file mapping. This bounds mapped
working memory, but the snapshot is still a complete temporary-file copy of
the source. Parsers and adapters that require whole-buffer inputs have not all
been migrated to range-based access.

## Local learning and offline operation

Morrow's adaptive learning store is local-only and uses Python's standard-library SQLite implementation. By default it is stored at ~/.local/share/morrow/learning.sqlite3; set the MORROW_LEARNING_DB environment variable to select another local path. No model endpoint, remote database, telemetry service, or network connection is used by this learning path.

The store keeps two distinct ledgers:

- **Command execution history:** successful/failed static commands, evidence-yield counts, target hash, objective, format, architecture, and report hash. A command's success is an execution-reliability signal—not proof that its analysis is correct. Ranking adjustments are bounded to ±3, remain neutral until at least three distinct target binaries have contributed, and each binary contributes one aggregate sample so repeated runs of one file cannot dominate.
- **Validated pattern observations:** only Phase-F supported/refuted candidates with clean validation, verified target integrity, resolved evidence IDs, and at least two independent support/refutation sources are retained. Similar evidence feature signatures are clustered into a promoted pattern only after the same disposition appears across at least three distinct target binaries. Conflicting dispositions with similar signatures block promotion.

The learning database is advisory and integrity-checkable. It does not rewrite prior reports, mutate the evidence graph, execute target binaries, or elevate unsupported hypotheses. It is separate from .rfdb analyst project files and the batch artifact corpus.


## Autonomous session persistence and resume

The unified static investigation controller persists sessions locally in
SQLite/WAL at ~/.local/share/morrow/sessions.sqlite3 by default. Set
MORROW_SESSION_DB to choose another local database. Checkpoints are SHA-256
verified and session events are hash-chained. Session records and checkpoint
history can be loaded by a new controller instance.

Partial investigations can resume at the last completed command boundary. The
resume path revalidates the canonical target path, SHA-256, and size, then
rebuilds the current command registry and static-only policy; executable
callables are never deserialized. A schema-v2 checkpoint is bound to the
normalized intent, capability-registry digest, execution-policy digest, tenant,
and allowed-root scope. Resume is rejected when any binding differs. Legacy
schema-v1 sessions remain readable for history but cannot be resumed because
they do not carry the complete binding set. The writer and reader both enforce
the embedded schema, bounded finite-JSON payload, and checkpoint integrity.

Before dispatch, Morrow persists a command-intent event containing an attempt
identifier, replay classification, and descriptor digest. After the runner
returns, it persists the result checkpoint and then the matching outcome event.
On restart, an in-flight command is reconciled against that journal and the
latest result checkpoint. Only a command whose current descriptor and explicit
safe_repeat_read_only policy match the recorded intent may be repeated.
Unknown/custom command behavior remains reconcile_required and blocks
automatic replay; a completed state checkpoint with a missing outcome event is
closed from the durable result without rerunning the command.

Morrow does not claim exactly-once execution or hard cancellation in the middle
of an in-process command. The replay classification is part of the capability
digest, and an invalid event chain or changed command descriptor fails closed.

The controller API is available directly:

~~~python
from reverse_forge.investigation_controller import UnifiedInvestigationController

controller = UnifiedInvestigationController()
partial = controller.run(
    intent="Perform static vulnerability research",
    target="/path/to/authorized-target",
    max_steps=1,
)
session_id = partial["unified_investigation"]["session"]["session_id"]

# A fresh controller instance can load and resume the same session.
controller = UnifiedInvestigationController()
history = controller.load_session(session_id)
completed = controller.resume(
    session_id,
    intent="Perform static vulnerability research",
    target="/path/to/authorized-target",
    max_steps=100,
)
~~~

Each report includes per-capability execution status. A catalog entry without
an adapter is marked implemented_but_unwired; a policy denial is
blocked_by_policy; a skipped command is not_run; and failures are reported as
failed. Catalog presence is never treated as proof that an operation ran.


### Failure isolation and bounded recovery

A failed command is recorded with its exception class and quarantined; Morrow
does not blindly retry unknown failures. Commands depending on missing output
facts remain blocked, while independent commands continue to collect evidence.
The default failure budget is three failed commands and can be configured from
one to ten using max_command_failures on the controller/runtime API. Reaching
the budget stops the run with command_failure_budget_exhausted. A report with
both successful and failed commands is partial, not failed, and can be resumed
from its last checkpoint.

## Cross-binary pattern reuse

Validated Phase-F observations are converted into deterministic technical feature sets from their claims and resolved evidence descriptions. Addresses and function-local names are not used as matching features. A feature cluster is promoted only when similar signatures with a consistent finding disposition appear across at least three distinct binaries; conflicting dispositions with similar signatures block reuse.

During adaptive planning, Morrow compares current facts and observations against promoted signatures using deterministic feature clustering and an overlap coefficient that tolerates broad fact corpora. A match can add at most four points to relevant static analysis commands and is recorded in the planner decision trace with its similarity and training-binary count. The current target is excluded from its own retrieval results. Matching is advisory: it does not create evidence, change a finding disposition, infer a vulnerability, or bypass normal command dependencies and static-only policy. Feature signatures have independent integrity hashes and retrieval fails closed if the store is corrupted.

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
git clone https://github.com/Midnight-Abyss/9R0JE6T-R10T.git
cd 9R0JE6T-R10T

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
| reverse_forge/capability_worker.py | POSIX worker process limits, bounded JSON result transport, timeout and resource-exhaustion reporting |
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
| reverse_forge/native_rust_bridge.py | Native backend selection, integrity and ABI checks |
| rust_core/ | Rust native implementation and C ABI surface |
| tests/ | Regression, differential, native and ground-truth qualification |

## Security and design documentation

- docs/SECURITY_MODEL.md — authorization boundaries and fail-closed security controls.
- docs/CAPABILITY_MATRIX.md — capability status and known limitations.
- docs/ANALYSIS_VALIDATION.md — differential and ground-truth validation.
- docs/SECOND_PASS_AUDIT.md — forensic audit findings and engineering notes.

## Project status

Version **0.0.1** is the current package version. The current implementation
baseline is main at 8f4bdf4 (2026-12-12). Recent changes include bounded
target-range APIs, aligned mmap-window reads, per-capability resource-budget
containment, and POSIX worker-process isolation. The latest local regression
gate completed with 1,155 passed, 3 skipped, and 45 subtests passed; three
existing HTTP/HIL tests were explicitly deselected because their environment
returned HTTP 403 responses. git diff --check passed. These results are local
to the recorded Linux test environment; they do not establish cross-platform
equivalence. Hosted CI and platform qualification workflows remain the
authoritative checks for each pushed commit. A passing test suite does not
imply that every analyzer supports every binary format, architecture, ABI, or
optimization level.

## Phase AA — Learning quality and poisoning resistance

The local learning ledger is schema v3. Pattern observations now carry a
hash-protected source-family identity. When a corpus harness can establish that
multiple compiler, optimization, or stripping variants came from one source
family, they count as one independent family for promotion. When lineage is
unknown, Morrow conservatively treats the exact target hash as its family; it
does not infer lineage from filenames or compiler metadata. Holdout matching can
exclude the entire current source family, not just the exact binary hash.

Pattern evaluation is separate from pattern promotion. A caller may record
explicit oracle-attested outcomes (true_positive, false_positive,
false_negative, true_negative, or unknown) with a stable oracle-report digest. A
true-negative label is rejected unless coverage is explicitly complete.
Precision, recall, and false-positive rate aggregate once per source family;
repeated builds cannot multiply a label, and conflicting labels within a family
collapse to unknown. Unknowns are visible but excluded from denominators. Duplicate
(pattern, target, oracle-report) evaluations are idempotent. Evaluation metrics
are descriptive and advisory: they do not rewrite findings, silently suppress
analysis, or promote unvalidated claims.

The ledger remains local/offline. Source-family lineage and evaluation rows are
integrity checked. Existing schema-v2 databases migrate conservatively by
assigning each legacy target its own source family; no historical relationship
is guessed. Source-family digests and the oracle-attested flag are caller-supplied
trust assertions, not cryptographic proof of lineage or oracle authenticity.
The ground-truth fixture emits a source-file digest so its build variants can be
grouped reproducibly. Negative outcomes (false negatives and true negatives)
require complete coverage. Five or more distinct-family oracle predictions with
precision below 0.5 remove only the pattern's planner priority bonus; they do not
suppress analysis. Static analysis remains read-only and target binaries are
never executed.

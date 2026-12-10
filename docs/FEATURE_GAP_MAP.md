# Morrow Feature Gap Map

**Baseline:** main at cc1c6dbccfa03a028c003f71683503b3b6ef544a; parser seed-corpus expansion is the active follow-on
**Execution model:** priority-first, difficulty-ordered, dependency-aware, non-linear
**Product constraint:** offline-first and static-only by default; analysed targets are compiled/inspected, never launched as ordinary host processes.

This is the concise feature map. Detailed acceptance criteria, evidence requirements, and the execution loop live in ROADMAP_CAPABILITY_CLOSURE.md.

The expanded rolling programme also maps new experimental features, promotion gates, and the non-absolute implementation workflow in [ROADMAP_NEXT_WAVE.md](ROADMAP_NEXT_WAVE.md).

## 1. Priority map, easiest to hardest within each group

### P0 — Runtime integrity and recoverability

| Order | Missing capability | Difficulty | State | Why it matters |
|---:|---|---|---|---|
| 1 | Runtime health/status contract for completed, partial, blocked, uncertain, and resumable sessions | Medium | Partial | Runtime reports include command diagnostics; controller reports now verify the session event chain, expose unresolved/uncertain command intents, and distinguish resume eligibility from safe replay. |
| 2 | Cooperative cancellation and deadlines across long-running analysis loops | Medium | Partial | Cancellation now propagates through ELF program/section/symbol/relocation/PLT parsing, PE section/directory/import/export/TLS/base-relocation loops, Mach-O fat-slice/load-command/symbol-table/code-signature/entropy loops, ZIP member decompression, chunked PDF/OLE2 scans, normalized section mapping, function discovery, recursive disassembly, function analysis, VSA, taint, and memory-dataflow CFG/fixed-point loops. Orchestrator command-level target reads use cancellable chunks and SHA-256 checks; runtime reads lazily load and reuse a verified immutable snapshot up to 256 MiB. The final integrity-verification pass and synchronous native adapters remain non-cancellable; controller scope/runtime preflight, direct standalone-constructor hashing and lazy analysis reads also check cancellation between chunks. |
| 3 | Per-command resource accounting and isolation for parsers/adapters | Medium–Hard | Partial | Adds command-scoped CPU-time accounting and a cooperative 120-second default CPU budget, bounded ELF table/PLT work, wall time/output/instruction metrics, a 16 MiB output cap, and archive input/entry/member/decompression budgets. Peak-memory enforcement and worker isolation remain open. |
| 4 | Hard cancellation for synchronous in-process adapters | Hard | Open | Requires cancellable worker/process boundaries; cooperative checks alone cannot interrupt every native call. |

**Already delivered P0 foundation:** durable command-intent/outcome journaling, safe-repeat descriptors, crash-window reconciliation, checkpoint compatibility, target/scope/policy binding, hash-chained events, and command-boundary resume (d9e2324). Cooperative cancellation now records a cancelled result without publishing facts; the command remains eligible for a fresh replay. Exactly-once execution and hard interruption of native calls are not claimed.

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
| Bounded cancellable archive member triage | PR #40 / edaac69 | Full Python suite: 1,130 passed, 3 skipped, 45 subtests; Rust: 7 passed | Hosted qualification pending |
| Parser fuzz harness prototype | PR #41 / e0115e4 | Full Python suite: 1,131 passed, 3 skipped, 45 subtests; 72 deterministic smoke inputs; 6 dedicated tests; clean wheel build | Main CI and ground-truth passed; iOS qualification was still running at last check |
| Reproducible parser seed corpus | active PR #43 branch | Full Python suite: 1,133 passed, 3 skipped, 45 subtests; 108 deterministic smoke inputs; 13 seed files; 8 dedicated tests; clean wheel build | Hosted qualification pending; Atheris campaigns not yet run |
## 3. Dependency graph

P0 cancellation, deadlines, and resource accounting lead to trustworthy long-running sessions and recoverable partial results.

P1 relocation/GOT slot identity plus stack and memory facts feed alias-aware taint, indirect call/jump and exception edges, and stronger interprocedural summaries.

P2 dominators/loops, API correlation, and type/object facts feed structured decompilation and analyst-grade semantics.

P3 benchmark corpus feeds oracle precision/recall, then confidence calibration, then learning promotion, rollback, and held-out strategy selection.

P4 CLI diagnostics, dossier export, and adapters feed the analyst workbench.

These arrows are hard dependencies only where the output is consumed by the next capability. Priority labels are not a waterfall.

## 4. Adaptive implementation plan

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

1. **P0 resource accounting:** extend the current wall-time, cooperative CPU-time, and output-size accounting with peak-memory, parser-recursion, and per-capability budgets.
2. **P1 cross-format relocation evidence:** add Mach-O rebase/bind records, PE relocation-to-instruction correlation, and relocation-backed pointer-table reconstruction while preserving loader-dependent uncertainty.
3. **P3 oracle metrics:** expand the benchmark corpus with known stack, GOT/PLT, EIP-relative, VSA, and interprocedural memory ground truth.
4. **P1 taint alias slice:** add one memory-backed source-to-sink path across a CFG join, then broaden to loops and calls.

This ordering is a starting queue, not a fixed sequence. If a smaller independent slice can be verified and shipped sooner, take it.

## 5. Completion criteria

A feature is not done because a module exists. It must be integrated, bounded, observable, fail closed under uncertainty, tested with relevant compiled/static fixtures, documented with honest maturity, and verified by local and hosted gates. Target binaries are never executed as part of ordinary static-analysis validation.

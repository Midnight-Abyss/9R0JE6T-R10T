# Architecture Gap Register — 2026-12-16

## Status and evidence boundary

This is an initial risk register based on the current capability catalog, training-data manifest, corpus quality report and the 45-domain evidence audit. It is **not** a completed source-code architecture review. Items marked "verify" are inspection requirements, not asserted implementation defects.

## Confirmed systemic issues

| ID | Severity | Gap | Evidence | Required remediation | Exit evidence |
|---|---|---|---|---|---|
| ARC-001 | Critical | Capability maturity and evidence coverage are conflated | 40/45 scope entries are target_met although 20 binary domains have only generated fixtures recorded | Introduce typed evidence classes and policy-derived domain states | Schema tests prove generated fixtures cannot satisfy real-world acquisition gates |
| ARC-002 | Critical | Training corpus is not suitable for fine-tuning | 415 records, 243 unique hashes, 46 split groups; all labels unreviewed; zero adjudicated positive/negative labels | Build adjudication workflow, family-aware split graph, frozen evaluation set and baseline | Independent quality report passes all dataset gates |
| ARC-003 | High | Corpus inventory is not independently reconciled to cloud artifacts in this checkpoint | Manifest declarations inspected; 1.7 GiB cloud corpus has not been rehashed in this audit | Generate a read-only SHA-256 inventory; reconcile every manifest entry, duplicate, missing file and orphan | Zero unexplained hash mismatches; all artifacts have immutable provenance |
| ARC-004 | High | Domain-level validation depth is uneven | Selected batches have structural oracle checks, while unresolved WASM and .NET disagreements remain documented | Standardize oracle contracts by format and preserve disagreements | Per-domain differential report with exact compared fields and unresolved cases |
| ARC-005 | High | One universal 10x target is not semantically valid for all 45 domains | Catalog includes binaries, encodings, formal mathematics, scientific records, materials and finance | Define domain-specific acquisition and validation policies | Every domain has explicit unit of evidence, source requirements and acceptance criteria |

## Architecture investigations required

| ID | Priority | Investigation | Questions to answer | Required artifact |
|---|---|---|---|---|
| ARC-006 | P0 | Capability registry and dispatch | Is there one canonical registry? Are engine selection, format confidence, fallback and unsupported states deterministic? | Capability dispatch map and contract tests |
| ARC-007 | P0 | Analyzer interface contracts | Do all analyzers return normalized evidence, diagnostics, completeness and resource-limit metadata? | Analyzer interface specification and conformance suite |
| ARC-008 | P0 | Orchestration and workflow isolation | Are independent jobs parallelizable? Are timeouts, cancellation, retries, backpressure and crash isolation explicit? | Execution state machine and stress-test report |
| ARC-009 | P0 | Evidence model and provenance | Are raw observations, derived facts, hypotheses and adjudicated findings separate types? Is every fact traceable to byte ranges and tool versions? | Evidence schema and lineage graph |
| ARC-010 | P0 | Resource and trust boundaries | Are decompression, archive nesting, parser recursion, memory, CPU, file count and output size bounded centrally? | Threat model and resource-budget matrix |
| ARC-011 | P1 | Cross-engine composition | Can PE/ELF/container/bytecode/firmware sub-engines compose without duplicating parsing or losing provenance? | Dependency graph and composition tests |
| ARC-012 | P1 | Incremental analysis and caching | Are cache keys content-addressed and configuration/version aware? Can partial results be reused safely? | Cache correctness tests and benchmark |
| ARC-013 | P1 | Observability | Are per-stage timing, memory, queue depth, parser failures and incomplete results emitted consistently? | Telemetry schema and operational dashboard |
| ARC-014 | P1 | Reproducibility and build provenance | Are builds reproducible and analyzer/tool versions pinned in each record? | Build attestation and reproducibility test |
| ARC-015 | P1 | Security of the analysis platform | Are untrusted inputs processed without execution, with sandboxing, least privilege and safe extraction? | Platform threat model and isolation validation |
| ARC-016 | P1 | Scenario integration | Do workflows produce coherent results across multi-file, nested-container, firmware and cross-architecture scenarios? | Scenario catalog and end-to-end acceptance suite |

## Recommended target architecture

The architecture should be organized around stable contracts rather than one-off parser integrations:

1. **Acquisition layer:** source allowlists, license/provenance capture, immutable hash inventory and quarantine.
2. **Identification layer:** multi-signal format identification with confidence, ambiguity and unsupported-format outcomes.
3. **Dispatch layer:** capability registry with deterministic engine routing and explicit fallback policy.
4. **Analysis layer:** bounded, isolated analyzers with a common result envelope.
5. **Evidence layer:** byte-range-backed observations, normalized entities, lineage, diagnostics and completeness.
6. **Correlation layer:** cross-artifact and cross-engine relationships without collapsing evidence provenance.
7. **Validation layer:** independent oracles, differential comparison, property tests, malformed corpus and regression.
8. **Learning-data layer:** dataset builders, label adjudication, lineage-aware splitting and evaluation.
9. **Operations layer:** queueing, concurrency, telemetry, reproducible deployment, resource controls and recovery.

This is a target model to compare against the implementation, not a claim that all nine layers are currently absent.

## Non-negotiable design constraints

- No downloaded executable, firmware, kernel module or code fragment is executed as part of corpus acquisition or static analysis.
- All parsing of untrusted data is bounded by explicit CPU, memory, recursion, decompression, member-count and output limits.
- Every finding is traceable to source artifact hash, analyzer revision, configuration, byte range or structural object, and supporting evidence.
- Model hypotheses must not silently become ground truth.
- A parser's successful return is not proof of semantic correctness or absence of vulnerabilities.
- Unsupported, partial, truncated, malformed and oracle-disagreement states are first-class results.
- Caches must include artifact hash, analyzer version, configuration and relevant oracle/tool versions in their identity.

## Next review sequence

1. Map repository packages and entrypoints to the nine target layers.
2. Trace one representative input end-to-end for PE, ELF, APK/DEX, firmware and one scientific domain.
3. Identify duplicate parsers, cyclic dependencies, inconsistent result envelopes and bypassed resource limits.
4. Benchmark orchestration before optimizing parser internals.
5. Refactor only after a failing contract test or measured bottleneck establishes the need.


## Codebase-documented technical debt confirmed by existing engineering documents

The following are not guesses: the current `docs/FEATURE_GAP_MAP.md`, `docs/RUNTIME_RESOURCE_MODEL.md`, `docs/ROADMAP_NEXT_WAVE.md` and `docs/CAPABILITY_MATRIX.md` explicitly describe these remaining limitations. They should be incorporated into the architecture remediation queue.

| ID | Severity | Documented limitation | Why it matters | Required next proof |
|---|---|---|---|---|
| ARC-017 | High | Range/stream migration remains partial; several specialist engines still consume whole images or buffers | Large inputs can multiply memory consumption and reduce throughput | Per-engine allocation and read-path map; migrate highest-cost consumers with equivalence tests |
| ARC-018 | High | Immutable snapshot creation still copies the complete source to temporary storage | Initial I/O and disk pressure remain proportional to full target size | Benchmark snapshot cost; evaluate platform-qualified immutable snapshot primitives without weakening identity binding |
| ARC-019 | High | Archive recursion is disabled; other parsers and native adapters still need dedicated budgets | Nested containers are not deeply analyzed, while unbounded recursive parsing would be unsafe | Explicit nested-container policy, depth/ratio/member budgets, adversarial corpus and termination tests |
| ARC-020 | High | Built-in native FFI operations are isolated in disposable workers, but custom native adapters remain in-process unless registered for isolation | A custom adapter may block or crash the parent process | Inventory every native entrypoint; require isolation registration or prove safe bounded behavior |
| ARC-021 | High | Worker process isolation is not a full hostile-code security sandbox | Process isolation and resource limits do not alone prevent all filesystem/network/privilege abuse | Threat-model-based sandbox qualification and least-privilege tests |
| ARC-022 | Medium–High | Hard resource enforcement varies by host; RLIMIT_AS is virtual-address-space-only, Windows temp growth guard is best-effort, and some OS quota guarantees remain open | Memory and filesystem guarantees differ across deployments | Platform matrix with measured enforcement modes; fail closed where policy requires hard containment |
| ARC-023 | Medium–High | Cancellation remains partial for final integrity verification and some native/in-process paths | Long-running operations may not stop promptly | Cancellation matrix across CLI/API/GUI/controller and all adapter types |
| ARC-024 | Medium | Several specialist dossier, disassembly, bytecode/config/crypto/archive/memory/PCAP/firmware/correlation consumers remain range-migration work | Integration paths may re-materialize data and defeat large-target scalability | Instrumented end-to-end memory profiles for representative scenarios |
| ARC-025 | High | Semantic and reverse-engineering gaps remain in loader state, interprocedural taint, indirect control flow, type recovery, decompilation and oracle-backed precision/recall | Structural parsing alone is not sufficient for dependable analyst conclusions | Ground-truth benchmarks and confidence-calibrated results for each semantic capability |

### Existing strengths to preserve

The same documents also record substantial foundations that should not be rewritten unnecessarily:
- A central capability registry and unified analysis orchestrator already exist.
- Built-in capabilities use spawned workers with parent-side result validation and bounded JSON IPC.
- Linux cgroup v2 and Windows Job Object containment are used when the host supports the required delegation/controls; weaker fallback modes are explicitly distinguished.
- Per-command budgets, cancellation checkpoints, verified snapshots, range-backed reads for selected parsers, and explicit partial/budget-exhausted states exist.
- Durable command-intent journaling, hash-chained session events and guarded resume are documented.
- The platform is static-only by default; ordinary host execution of analyzed targets is not the default workflow.

The remediation strategy should therefore be targeted migration and qualification, not wholesale replacement of these foundations.

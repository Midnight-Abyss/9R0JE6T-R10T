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

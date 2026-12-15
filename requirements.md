# Morrow — Product and Security Research Requirements

**Mission:** Find security defects that ordinary scanners, superficial reviews, and time-constrained audits miss by building a deeply semantic, autonomous, evidence-driven reverse-engineering and binary-security research platform.

**Motto:** Understand the artifact. Reconstruct its behaviour. Challenge its security assumptions. Prove what can be proven. Never confuse a hypothesis with a finding.

## 1. Product definition

Morrow is not a product-cloning tool. It reconstructs enough of a target's structure and behaviour to reason about security: formats, code, control flow, data flow, trust boundaries, state transitions, external interactions, and runtime-dependent behaviour.

The system must be autonomous in orchestration, not unaccountable in conclusions. It may plan, select tools, run bounded analyses, correlate evidence, identify uncertainty, and propose the next experiment. High-impact actions, target execution, network interaction, and artifact modification require explicit policy and authorization.

## 2. Reality and scope boundary

"Every binary in existence" and perfect recovery are not finite or honestly testable acceptance criteria. Morrow shall instead use an extensible capability model with explicit support levels for each format × version × architecture × ABI × platform × analysis capability tuple.

Support levels:
- **Recognized:** reliable identification and safe metadata extraction.
- **Parsed:** validated structural parsing with bounds and error reporting.
- **Decoded:** instruction/bytecode decoding with version-aware semantics.
- **Analyzed:** CFG, data flow, call graph, and relevant semantic analyses.
- **Correlated:** static evidence linked to runtime, symbol, source, or independent-oracle evidence.
- **Qualified:** acceptance suite passes on declared hosts and representative real artifacts.

No format may be called fully supported merely because its magic bytes are recognized or its header parses.

## 3. Functional requirements

### FR-01 — Artifact intake and identity
- Accept files, directories, archives, firmware images, disk images, memory dumps, object files, executables, libraries, bytecode, and nested containers.
- Compute cryptographic identity, size, provenance, and target metadata before analysis.
- Detect polyglots, overlays, nested payloads, malformed metadata, overlapping regions, duplicate paths, path traversal, symlinks, compression bombs, and resource-exhaustion risks.
- Preserve immutable source snapshots; record each extracted member's parent and content hash.
- Support partial analysis with explicit truncation and completeness fields.

### FR-02 — Extensible format and architecture adapters
- Use stable adapter interfaces for parsers, loaders, disassemblers, lifters, symbol providers, runtime providers, and independent oracles.
- Initial format families: ELF, PE/COFF, Mach-O/FAT, DEX/ART, JVM class/JAR, .NET PE/CLI, WebAssembly, eBPF, firmware/boot formats, object/archive formats, and mobile/container packages.
- Architectures are capability-specific, not assumed from host CPU: x86, x86-64, ARM/Thumb, AArch64, MIPS, PowerPC, RISC-V, plus embedded/DSP/GPU ISAs through adapters.
- Version, endianness, ABI, relocation, loader, and calling-convention differences must be explicit.
- Unsupported or ambiguous constructs must be preserved as unresolved evidence, not guessed.

### FR-03 — Structural and semantic recovery
- Recover sections/segments, symbols, imports/exports, relocations, exception/unwind metadata, debug data, resources, signatures, and loader behaviour where applicable.
- Recover functions with boundary confidence and provenance.
- Decode instructions and lift them to a normalized intermediate representation without discarding architecture-specific semantics.
- Recover CFGs, exceptional edges, indirect control flow, jump tables, tail calls, recursion, and interprocedural call relationships.
- Perform CFG-aware register, stack, memory, alias, value-set, type, and interprocedural argument/return/effect analysis.
- Model concurrency, async callbacks, signals, IPC, syscalls, kernel/user boundaries, and runtime dispatch where required.
- Distinguish static reachability from feasible execution.

### FR-04 — Security reasoning and missed-defect discovery
- Identify trust boundaries, input sources, sensitive sinks, privilege transitions, authentication/authorization checks, cryptographic use, parsing boundaries, memory ownership, and unsafe state transitions.
- Correlate candidates for memory safety, integer/size arithmetic, parser differentials, deserialization, injection, race conditions, confused-deputy, access-control, cryptographic misuse, information disclosure, sandbox escape, and supply-chain defects.
- Support cross-function/module taint, path-sensitive reasoning where feasible, symbolic/concolic constraints, and differential testing.
- Search for inconsistencies between validation and use, caller/callee assumptions, parser interpretations, signed/unsigned conversions, bounds checks, object lifetime, and error paths.
- A scanner's silence is not a negative label. "No finding" must include analyzed scope, unsupported features, coverage, and oracle limitations.

### FR-05 — Evidence and finding integrity
- Every claim links to artifact hash, member path, format/architecture, function/method, instruction or byte offset, analysis version, evidence chain, and supporting observations.
- Classify output as fact, derived evidence, heuristic, hypothesis, confirmed defect, or unresolved.
- Findings include confidence rationale, preconditions, reachability status, impact hypothesis, counter-evidence, and reproducibility instructions.
- Confirmation requires independent evidence: validated test, differential oracle, controlled reproduction, or expert-reviewed proof. A model score is never confirmation.
- Reports state false-positive risks, coverage gaps, truncation, and analysis failures.

### FR-06 — Autonomous investigation
- Maintain a target-specific investigation graph and resumable, integrity-checked event journal.
- Plan tasks by expected information gain, risk, cost, and dependency; prioritize unexplored attack surface and weakly covered semantics.
- Select tools from a capability registry based on declared inputs, outputs, side effects, and confidence.
- Run isolated, resource-bounded workers; validate outputs in the parent process.
- Re-plan when evidence contradicts a hypothesis or a parser/analysis capability is missing.
- Stop safely on budget exhaustion, policy violation, target mutation, or untrusted tool output.
- Do not autonomously exploit third-party targets, persist, exfiltrate, evade detection, or modify binaries.

### FR-07 — Learning and model integration
- Maintain a provenance-aware corpus of artifact metadata, analysis traces, ground-truth fixtures, differential results, adjudicated findings, and negative controls.
- Keep raw binaries outside Git unless license and redistribution rights are explicitly verified.
- Store labels separately from model-generated hypotheses; track annotator/oracle, confidence, scope, and adjudication.
- Prevent target-family leakage across train/validation/test splits.
- Use models for query planning, IR explanation, hypothesis generation, evidence summarization, and analyst assistance; deterministic validators and analysis engines retain authority.
- Fine-tuning is a later decision. First produce a high-quality, versioned, auditable dataset and baseline evaluation set.

### FR-08 — Platform independence
- Separate host platform, target platform, target ISA, file format, runtime, and analysis backend.
- Maintain host qualification for Linux, Windows, and macOS; target analysis must not assume the host can execute the target.
- Provide offline mode with pinned tools and deterministic local operation.
- Provide portable adapters and explicit capability negotiation for optional external tools.
- Treat mobile, embedded, firmware, kernel, hypervisor, and GPU targets as distinct qualification tracks.

### FR-09 — Reproducibility and operations
- Deterministic reports for fixed inputs, tool versions, and configuration where possible.
- Record tool versions, configuration, environment, resource usage, cache state, and oracle versions.
- Provide per-analysis CPU, memory, wall-time, and output budgets.
- Support cancellation, crash recovery, safe cleanup, and no-input-mutation guarantees by default.
- Use Rust for performance-critical parsers, IR, graph/data-flow engines, and isolated native components where it improves correctness or performance; retain Python for orchestration and research velocity. Assembly is reserved for measured, justified hot paths—not assumed to be universally faster.

### FR-10 — Real-artifact corpus acquisition and qualification
- Maintain a versioned acquisition manifest for each binary family, with source URL, immutable revision or release, license identifier, acquisition timestamp, SHA-256, size, architecture/ABI, toolchain/runtime version where known, and redistribution status.
- Establish a baseline of at least ten distinct artifact hashes per supported family. Prefer at least three independent source projects per family; increase source diversity rather than counting rebuilds or version duplicates as independent samples.
- Cover executable, shared-library, object, managed-runtime, mobile-package, and bytecode variants where the family supports them. Record architecture, ABI, endianness, compiler, linker, optimization, stripping, and signature dimensions when available.
- Verify downloads against official checksums or repository/package index metadata. Record verification method and result; do not infer integrity from HTTPS alone.
- Keep third-party raw binaries outside Git unless redistribution rights are explicitly verified. Commit hashes, provenance, analysis records, and reproducible acquisition instructions instead.
- Run analyzers individually and in bounded parallel batches. Preserve per-artifact output, resource limits, truncation state, and independent-oracle comparisons.
- Treat oracle disagreement as an unresolved differential case until independently triaged. Never convert successful parsing, a clean scanner result, or format agreement into a verified-negative security label.
- Default to static analysis. Installation, loading, or execution requires an explicitly authorized and isolated target environment.

### FR-11 — Multi-domain capability taxonomy
- Maintain a machine-readable capability catalog covering executable/object formats, libraries, runtime bytecode, legacy formats, firmware, kernel artifacts, memory snapshots, raw code fragments, binary encodings, opaque binary data, and explicitly separate scientific/formal/financial domains.
- Catalog membership is a scope declaration, not an implementation claim. Each capability records its domain, adapter/engine type, target platform, priority, maturity state, evidence, and qualification gaps.
- Keep executable reverse engineering separate from scientific datasets and mathematical/financial models. Share ingestion, provenance, validation, reproducibility, evidence, and reporting infrastructure only where semantics are compatible.
- Model wrappers, archives, slices, members, and embedded payloads as parent-child artifact relationships with independent hashes and bounded recursion.
- Support static inspection by default. Raw code fragments, kernel artifacts, firmware, dumps, and proprietary console formats must never be executed or modified implicitly.
- Expose capability status at format × version × architecture × ABI × platform × analysis stage; unsupported constructs remain explicit gaps.
- Require per-domain benchmarks, independent references, ground truth, and domain-specific acceptance gates before promoting a capability to qualified.
- Add extensible adapters for scientific catalog/data analysis and formal bit-vector/relation reasoning without routing those inputs through native executable parsers.

### FR-12 — Specialized static and non-executable domain engines
- Route COFF objects, ar archives, JVM classfiles/JAR containers, eBPF ELF objects, firmware records/images, and structured data to format-specific parsers rather than treating every input as a native executable.
- Enforce input, member, section, instruction, recursion, and decompression budgets. Reject malformed offsets, integer overflows, invalid checksums, inconsistent block maps, and unsupported archive modes explicitly.
- Support bounded static parsing of Intel HEX, Motorola S-record, UF2, DTB/FDT, COFF, System V/GNU ar, JVM constant pools/Code attributes, eBPF instruction streams, and Xbox 360 XEX2 headers/optional headers/security-info extents, and Original Xbox XBE headers/certificates/section tables.
- Keep headerless formats such as DOS COM as low-confidence candidates unless a trusted source or explicit format hint is available; never claim magic-based certainty where none exists.
- Provide separate typed APIs for binary encodings, formal relations/trees, astronomy, materials, and financial payoff models. These engines must not route non-executable data through native disassemblers.
- State whether results are format recognition, structural parsing, decoding, semantic analysis, or security qualification. These are distinct maturity stages.

### FR-13 — Corpus acquisition, provenance, and training governance
- Every acquired record must retain source URL/identifier, retrieval timestamp, SHA-256, artifact or record type, license status, acquisition method, tool versions, and validation evidence.
- Mark every record as observational, synthetic, generated fixture, or third-party artifact. Never mix synthetic vectors with live observations without an explicit field.
- Ten samples per family are a smoke-test baseline only; they do not qualify a format, architecture, ABI, version, or security-analysis capability.
- Keep third-party raw binaries and data outside Git unless redistribution rights are verified. Commit provenance manifests and reproducible acquisition tooling instead.
- Keep security labels separate from domain facts. Scientific catalog rows, format-valid binaries, and synthetic payoff vectors are not vulnerability-positive or verified-negative security labels.
- Do not enable model training or fine-tuning until source rights, deduplication, family-aware split integrity, label adjudication, independent ground truth, and held-out evaluation gates pass.

## 4. Non-functional requirements
- **Correctness:** malformed input never becomes trusted structure; bounds and integer arithmetic are checked.
- **Soundness transparency:** every analysis states assumptions and unsupported semantics.
- **Security:** least privilege, sandboxing, no implicit network, no implicit execution, immutable input, secrets redaction, and supply-chain verification.
- **Scalability:** streaming/range-backed I/O, incremental indexing, bounded graph algorithms, and explicit truncation.
- **Extensibility:** versioned plugin/adapter contracts and conformance tests.
- **Usability:** machine-readable evidence graph plus analyst-readable reports.
- **Privacy/licensing:** corpus provenance, consent, retention, and redistribution rights are mandatory metadata.

## 5. Acceptance metrics

Evaluate per capability tuple and artifact family, not by one vanity percentage:
1. Parser correctness: differential agreement, malformed-input rejection, and fuzz crash rate.
2. Decoder correctness: instruction-boundary and semantic agreement against independent decoders.
3. CFG quality: precision/recall against ground-truth functions and edges.
4. Data-flow quality: precision/recall for register, memory, taint, and interprocedural facts.
5. Security efficacy: seeded-defect recall, false-positive rate, time-to-evidence, and independently confirmed discoveries.
6. Autonomy: useful task completion, redundant-work rate, budget compliance, safe-stop rate, and reproducibility.
7. Platform coverage: qualified capability tuples, not format-name counts.
8. Performance: throughput and peak resources on fixed, published corpora.
9. Learning: held-out family generalization, calibration, evidence citation accuracy, and regression rate.

## 6. Explicit non-goals
- Recreating or cloning commercial products.
- Claiming universal or perfect decompilation.
- Treating every suspicious API, string, heuristic, or model output as a vulnerability.
- Training on unlicensed proprietary binaries or unverified vulnerability labels.
- Autonomous exploitation or unauthorized testing.
- Replacing deterministic analysis and human adjudication with an LLM.

## 7. Definition of success

Morrow succeeds when it can take an authorized, previously unseen artifact; establish what it is; map its attack surface; recover and explain relevant behaviour with measured uncertainty; generate testable security hypotheses; validate them through independent evidence in a controlled sandbox; and produce a reproducible, provenance-complete report exposing both findings and blind spots.

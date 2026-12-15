# Morrow — Engineering and Research Roadmap

This roadmap turns requirements.md into measurable delivery gates. It is capability-driven and iterative: a format or architecture is not complete merely because an initial parser exists.

## Operating principles
1. Build evidence quality before model scale.
2. Treat every analysis as a claim with provenance and a coverage boundary.
3. Reuse existing Rust/Python engines; do not rewrite working subsystems without measured justification.
4. Add formats through adapters and conformance suites, not scattered conditionals.
5. Keep target execution, network access, and mutation opt-in and sandboxed.
6. Models may propose; deterministic engines and independent validation verify.
7. Publish per-format/per-architecture qualification. Never publish an unsupported global reverse-engineering percentage.

## Baseline: implementation versus proof

The repository documents and implements substantial static-analysis infrastructure: ELF/PE/Mach-O and archive triage; function and CFG recovery; supported x86/x64 register and memory data flow; bounded interprocedural summaries; taint and value-set candidates; local learning and resumable investigation; native Rust/C/Python paths; Android manifest/resource/DEX work.

These are implementation claims, not blanket qualification. Current gaps:
- Recent DEX register metrics are lexical, not SSA or CFG-aware reaching definitions.
- DEX source-level decompilation, complete instruction semantics, and interprocedural API reachability are incomplete.
- The default F-Droid Client 2.0.3 APK run inspected 128 of 973 declared archive entries and reported analysis_complete=false. A full 973-entry pass observed 31 case-insensitive path-collision groups; Android ZIP paths are case-sensitive, so these are not automatic malicious classifications.
- The pipeline Stage 8 summary previously claimed decompiled call paths and runtime telemetry even when Ghidra produced zero decompilations and Stage 7 was skipped. The telemetry wording is now conditional; the decompilation wording has been removed.
- Android patching is analysis-only, with 0/8 patching gates accepted. Patching is not a product priority.
- README host support lists Linux x86-64, Windows x86-64, macOS x86-64/ARM64 and iOS native integration; deep target analysis is not uniform across formats, ISAs, ABIs, or hosts.
- A single APK or a large test count does not establish broad binary coverage or zero-day detection efficacy.

## Phase 0 — Reproducible baseline and capability ledger
**Deliverables**
- Machine-readable capability matrix: format × version × architecture × ABI × host × operation.
- Map every README capability to source modules, tests, fixtures, and evidence reports.
- Identify duplicate implementations, stale claims, TODOs, unsupported paths, and analysis caps.
- Pin independent oracle versions and baseline corpus hashes.

**Exit gate**
- Every advertised capability has at least one test and one documented boundary.
- Unsupported claims are removed or marked partial.
- Clean full test suite and native build on supported host runners.

## Phase 1 — Training-data foundation (current priority)
**Deliverables**
- Versioned JSONL evidence schema and dataset manifest.
- Provenance and licensing registry; raw binaries stay out of Git by default.
- Normalizer for Morrow reports, parser fixtures, fuzz outcomes, and differential-oracle observations.
- Seed corpus with licensed/public or synthetic samples and exact artifact hashes.
- Label taxonomy: ground-truth positive, verified negative within stated scope, ambiguous, unsupported, parser failure, and unreviewed candidate.
- Family-aware train/validation/test splits and deduplication by hashes and similarity.
- Dataset quality report: coverage, missing labels, class balance, leakage checks, provenance completeness.

**Exit gate**
- Every record has schema version, artifact identity, source/license status, tool version, scope, evidence, and label provenance.
- No proprietary or third-party binary is redistributed without rights.
- No unreviewed candidate is mislabeled as confirmed vulnerability.
- A reproducible command regenerates the same normalized dataset.

## Execution checkpoint — 2026-12-15

**Phase 1 progress: foundation implemented; quality exit gate not yet met.**

- Added a deterministic builder for Git-tracked first-party binary fixtures and a regression for provenance, reproducibility, and family-aware split grouping.
- Added three x86_64 ELF variants (no-frame-pointer, stripped, unstripped) to corpus v0.3 as six identity/observation records.
- Current corpus inventory: 16 records, 5 unique artifact hashes, 3 source/binary families, and 2 represented format families (APK/ZIP and ELF).
- All labels remain unreviewed. There are zero adjudicated vulnerability positives and zero verified-negative controls.
- The three related ELF variants share one split group; the two APK versions are recognized as the same underlying artifact family.
- Full Python regression: 1,315 passed, 8 skipped, 129 subtests passed. The working tree was clean after validation.
- Dataset quality report: `training_data/quality_report.md`.

**Remaining Phase 1 blockers:** broaden formats, architectures, and independent source projects; add oracle-backed parser outcomes and adjudicated positive/bounded-negative controls; complete provenance and license review; produce meaningful family-aware holdouts and leakage checks. The current seed is not fine-tuning ready.

## Phase 2 — Parser and loader conformance
**Deliverables**
- Differential parser suite for ELF, PE/COFF, Mach-O/FAT, APK/ZIP, DEX, JVM, CLI/.NET, WASM, eBPF, and selected firmware/container formats.
- Version/endianness/architecture coverage; malformed, truncated, overlapping, and adversarial fixtures.
- Fuzzing and mutation harnesses with minimized regression cases.
- Streaming/range-backed parsing and explicit completeness/resource budgets.

**Exit gate**
- Parser results agree with independent tools on declared fields.
- No out-of-bounds access, unbounded allocation, or silent partial-success.
- Unsupported constructs are surfaced in structured output.

## Phase 3 — Unified IR and semantic decoder coverage
**Deliverables**
- Versioned IR with lossless byte/instruction provenance and architecture-specific semantic extensions.
- Instruction semantics and register alias models for x86/x64, ARM/Thumb, AArch64, MIPS, RISC-V, and PowerPC.
- Bytecode IRs for DEX/ART, JVM, .NET CIL, WASM, and eBPF.
- Differential instruction tests and decoder uncertainty reporting.

**Exit gate**
- Per-ISA instruction-boundary and semantic conformance thresholds are published.
- Unknown instructions never silently become no-ops.
- IR round-trip/provenance tests pass.

## Phase 4 — CFG, SSA, and whole-program data flow
**Deliverables**
- CFG-aware reaching definitions and SSA/phi construction for DEX and remaining supported native paths.
- Correct partial/wide register semantics, exception edges, call/return summaries, and memory alias models.
- Interprocedural call graph, dispatch resolution, callback/virtual/interface analysis.
- Taint and value-set analyses over shared IR and evidence graph.

**Exit gate**
- Ground-truth precision/recall reported for each architecture/format.
- Branch joins, loops, exception paths, indirect calls, and unresolved semantics have explicit tests.
- Cross-method facts cite exact instruction and method provenance.

## Phase 5 — Behaviour reconstruction and runtime differential
**Deliverables**
- Optional isolated execution adapters: emulators, debuggers, syscall/API tracers, Android instrumentation, and platform-native sandboxes.
- Static-versus-dynamic differential evidence: observed branches, imports, syscalls, memory effects, protocol/state transitions.
- Snapshotting, deterministic replay where possible, network-deny default, and strict execution policy.
- Coverage-aware test generation; no uncontrolled fuzzing against external services.

**Exit gate**
- Dynamic runs are reproducible, bounded, and target-authorized.
- Runtime evidence is separated from static inference.
- Sandbox escape tests and cleanup validation pass.

## Phase 6 — Security hypothesis engine
**Deliverables**
- Threat models for memory safety, parser differentials, authz/authn, crypto, serialization, concurrency, IPC, privilege boundaries, and supply-chain risks.
- Source/sink and invariant catalogs with versioned semantics.
- Candidate generation with counterexample search, path constraints, and evidence graphs.
- Differential tests against mature tools and seeded vulnerability suites.

**Exit gate**
- Report recall, precision, false-positive rate, and time-to-evidence on held-out targets.
- Findings require reproducible evidence; API presence alone is never a vulnerability.
- Independent review confirms every confirmed label.

## Phase 7 — Autonomous research controller
**Deliverables**
- Investigation graph, capability registry, cost/risk-aware planner, durable checkpoints, and safe resume.
- Active learning: choose next analysis by expected information gain and unexplored attack surface.
- Worker isolation, command allowlists, resource budgets, cancellation, and policy gates.
- Automatic regression-case generation from confirmed parser/analysis defects.

**Exit gate**
- Autonomous runs stay within policy and budget.
- Repeated runs are reproducible; failed or ambiguous tasks are reported honestly.
- No unapproved target execution, network action, exploitation, or mutation.

## Phase 8 — LLM-assisted analyst and fine-tuning
**Deliverables**
- Establish non-fine-tuned baselines first.
- Task-specific datasets for tool planning, evidence extraction, IR explanation, hypothesis ranking, uncertainty calibration, and report synthesis.
- Retrieval from versioned technical references and the project's own evidence graph.
- Fine-tune only when evaluation demonstrates a measurable gap not solved by retrieval, prompting, or deterministic tooling.
- Holdout tests by binary family, source project, compiler, and architecture.

**Exit gate**
- No training/test family leakage.
- Citation and evidence fidelity measured; hallucinated offsets/findings are critical failures.
- Model cannot override tool evidence, policy, or confirmation gates.

## Phase 9 — Platform and ecosystem qualification
**Deliverables**
- Linux, Windows, and macOS host CI; ARM64 and x86-64 host coverage where practical.
- Target tracks for Android/iOS, embedded firmware, kernel/drivers, bootloaders, hypervisors, GPU/accelerator binaries, and WebAssembly/eBPF.
- Adapter SDK and external-tool compatibility matrix.
- Signed releases, SBOM, reproducible builds, and security review.

**Exit gate**
- Each published capability tuple has a repeatable qualification report.
- Platform-specific gaps are explicit; host compatibility is not confused with target support.

## Phase 10 — Continuous discovery and validation
**Deliverables**
- Continuously curated public and synthetic benchmark corpus.
- Regression on new compiler/runtime/format versions.
- Red-team/blue-team review of Morrow's own parser, planner, sandbox, and evidence pipeline.
- Responsible disclosure workflow and reproducible private case management.

**Exit gate**
- New discoveries enter the corpus only after independent review and rights checks.
- Every release includes benchmark deltas, known blind spots, and regression status.

## Immediate execution order
1. Build training-data schema, provenance policy, report normalizer, and first reproducible seed set.
2. Re-run current real APK analysis with complete archive coverage or explicit partial-coverage metadata; investigate the four path-collision observations.
3. Inventory current tests and capability claims against actual code.
4. Add DEX CFG-aware reaching definitions and SSA; do not promote lexical counters to data-flow claims.
5. Add cross-format differential fixtures and per-capability scorecards.
6. Only then decide which model and fine-tuning method is justified.

## Progress reporting contract
Report progress separately for implementation, tests, independent-oracle validation, real-artifact validation, platform qualification, dataset quality, and security confirmation. Do not average these into one misleading completion percentage. A feature is complete only when its defined exit gate passes.

## Execution checkpoint — parser corpus v0.4

- Indexed all 179 Git-tracked parser fuzz regression inputs with SHA-256, size, signature-level format, parser target, bounded replay outcome, provenance, limitations, and source-family split grouping.
- Corrected the evidence schema so artifact.raw_artifact_committed is a boolean rather than an invalid constant-false restriction.
- All new labels remain unreviewed; replay completion is not treated as successful parsing or a security verdict.
- Remaining Phase 1 gates: independent format oracles, architecture diversity, adjudicated positive examples, bounded negative controls, and leakage-resistant project-family splits.

## Execution checkpoint — ELF oracle v0.5

- Added a non-executing differential harness comparing Morrow ELF header observations with GNU readelf and raw ELF identification/header fields.
- Compared 106 ELF regression inputs: 102 complete header matches, 1 partially comparable malformed identification header, and 3 readelf rejections.
- No comparable header-field mismatches remain. All oracle records are unreviewed; header agreement is not a security verdict.
- Next gates: independent PE and Mach-O header oracles, ARM/AArch64/RISC-V artifacts, semantic parser differential testing, and adjudicated security labels.


## Execution checkpoint — controlled PE/Mach-O coverage v0.6–v0.7

- Added deterministic first-party PE32+ x86-64 and Clang-produced Mach-O x86-64 object fixtures.
- Added independent PE comparison using pefile plus file(1), and Mach-O comparison using file(1); both controlled fixtures matched all selected checks.
- Corrected v0.4 format labels: 20 MZ-prefixed fuzz samples are MZ candidates, not validated PE images. Parser dispatch remains documented separately from format identification.
- Remaining gaps: valid PE32 and PE32+ coverage across more machine types, Mach-O universal/fat binaries and arm64, non-x86 ELF, DEX/JVM/WASM, and deeper semantic oracle comparisons.


## Execution checkpoint — architecture matrix v0.8

- Added reproducible first-party builds for AArch64, ARMv7, RISC-V64, and WebAssembly wasm32 from one source function.
- Added independent GNU readelf comparisons for ELF class, machine, and ET_REL type; added file(1) plus Morrow parser checks for WASM v1.
- All four controlled format/architecture checks pass. All artifacts share one split group to prevent cross-target source leakage between train/validation/test partitions.
- Dataset generation provenance now tracks the latest source-corpus commit rather than HEAD, avoiding unrelated commits changing generated evidence.
- Remaining: independent WASM validator, big-endian ELF, additional ABI variants, PE32/ARM64 and Mach-O arm64/fat validation, and deeper section/relocation/symbol differential comparisons.


## Execution checkpoint — cross-version split integrity

- Added a SHA-256 keyed union-find normalizer across all dataset versions. Identical artifact bytes now resolve to one canonical split group even when separate builders originally assigned different group IDs.
- The audit found nine artifact hashes with cross-version group conflicts; normalization updated 297 records and eliminated all conflicts.
- Idempotence verified: a second --check run made zero changes. Current corpus: 325 records, 184 unique artifacts, 4 connected split groups.
- Four split groups are insufficient for meaningful held-out ML evaluation. Fine-tuning remains blocked pending substantially more independent artifact/source families and adjudicated labels.

## Execution checkpoint — real-artifact expansion v0.9–v0.14

**Phase 1 progress: corpus breadth materially improved; quality exit gate remains open.**

### Acquisition and analysis

- Added ten real-world x86-64 ELF executables from ten independent Rust projects in Assemblage. Morrow ELFAnalyzer was compared against GNU readelf, GNU objdump, and file(1): 10/10 selected header/class/entry checks agreed.
- Added ten Windows x86-64 PE executables from ten official GitHub releases. Morrow PEAnalyzer, GNU objdump, and file(1): 10/10 PE identification, architecture, and entry-point checks agreed.
- Added ten macOS x86-64 Mach-O executables from official GitHub releases. Morrow MachOAnalyzer and file(1): 10/10 format and architecture identifications agreed.
- Added ten WASM v1 modules from Binaryen, WABT, and wasm-bindgen. Morrow BytecodeManagedEngine and file(1) recognized all ten. Wasmtime 51.0.0 accepted eight during compile/validation; two remain unresolved validator disagreements and are not classified as Morrow defects.
- Added ten F-Droid APK package releases across ten apps. All ten downloaded APK hashes matched official F-Droid index metadata; all ten ZIP CRC checks passed. Morrow archive triage generated four records per APK, and 27 DEX members received bounded BytecodeManagedEngine analysis. One APK is byte-identical to an earlier seed artifact, so the batch adds nine unique APK hashes.
- Added ten .NET CLR assemblies from official NuGet packages with MIT, Apache-2.0, or BSD-3-Clause license expressions. Morrow BytecodeManagedEngine identified all ten as DOTNET_CLR; dnfile found CLR metadata and an Assembly table in all ten. dnfile emitted one compressed-integer warning during the batch; this remains an unresolved parser/oracle warning requiring per-artifact triage.

### Dataset state

- Dataset versions v0.9 through v0.14 now include 60 downloaded artifacts across ELF, PE, Mach-O, WASM, Android APK/DEX, and .NET CLR. Because one APK duplicates an earlier seed artifact, these add 59 unique artifact hashes.
- Current corpus: **415 JSONL records, 243 unique artifact hashes, 46 connected split groups**.
- Global SHA-256 split normalization reports zero unresolved conflicts; the follow-up check-only run reports zero changes.
- All records remain unreviewed. There are still zero adjudicated vulnerability-positive labels and zero verified-negative controls. The corpus is not ML-split-ready and is not fine-tuning-ready.
- Third-party raw binaries and package archives remain outside Git. Only hashes, provenance, analysis observations, and evidence records are committed. No downloaded executable, APK, or assembly was installed or executed.

### Validation and repository state

- Full Python suite after v0.14 and corpus-audit tooling: **1,324 passed, 8 skipped, 129 subtests passed**, one expected duplicate-ZIP warning, 191.16 seconds.
- Focused corpus-audit and dataset regressions: **5 passed**. Split normalization check: **243 hashes, 46 groups, zero conflicts**.
- Corpus data commit: 76059d4; corpus-audit tooling commit: 8b0c86c. Main was clean and synchronized after the audit-tooling push.

### Next execution order

1. Triage the two Wasmtime-rejected WASM modules and capture exact validator diagnostics, feature requirements, and a second independent validator result.
2. Isolate the dnfile compressed-integer warning to a specific assembly and compare the affected metadata stream with another CLR metadata reader.
3. Add reproducible acquisition and analysis scripts for the six completed families; current batch commands must become deterministic, reviewable tooling rather than one-off cloud commands.
4. Expand architecture and ABI diversity: ELF ARM/AArch64/RISC-V/big-endian, PE ARM64/PE32, Mach-O arm64/fat, and WASM component/feature variants.
5. Add JVM class/JAR, eBPF, firmware, object/archive, and additional mobile/runtime families; do not mark a family qualified on ten samples alone.
6. Adjudicate seeded positives and bounded negatives with independent ground truth. Preserve unreviewed labels until that review exists.
7. Publish per-format/per-architecture parser and semantic scorecards before considering model training.

**Decision:** keep fine-tuning disabled. The next bottleneck is independent semantic validation and ground-truth adjudication, not raw sample count.


## Scope expansion checkpoint — multi-domain capability taxonomy

### Objective
Expand the product scope to cover the complete requested taxonomy while preserving engineering correctness: executable reverse engineering, binary representation/encoding analysis, and separate scientific/formal/financial analysis domains.

### Implemented in this checkpoint
- Added capabilities/catalog.json with 45 capability entries spanning native/legacy formats, libraries, runtimes, firmware, kernel and memory artifacts, raw code fragments, numeric/character/error-control encodings, opaque blobs, astronomy, mathematics, materials science, and finance.
- Added scripts/validate_capability_catalog.py and regression tests for catalog schema, duplicate identifiers, and evidence requirements.
- Added FR-11 to requirements.md to establish domain separation, evidence-backed maturity, parent-child artifact modeling, and per-capability qualification.
- Added capabilities/README.md documenting the boundary between binary-security analysis and non-executable domain engines.

### Maturity rules
- existing_partial is not equivalent to qualified. It requires evidence and exact capability scorecards.
- planned and planned_research are not represented as implemented.
- separate_domain identifies work requiring a domain-specific engine and benchmark rather than a native executable parser.
- No universal-support or zero-day-detection claim is implied by taxonomy size.

### Next execution sequence
1. Inventory actual code, tests, and corpus evidence against every existing_partial entry; downgrade unsupported claims.
2. Build a versioned capability scorecard schema with stages: recognized, parsed, decoded, analyzed, correlated, qualified.
3. Prioritize P0 gaps: universal/thin Mach-O slices, COFF objects and static archives, eBPF, firmware image families, JVM class/JAR, and complete Android/DEX coverage.
4. Implement raw-image and address-map analysis with explicit base-address uncertainty; add UF2, Intel HEX, S-record, and DTB parsers with independent fixtures.
5. Add bit-vector/encoding adapters (BCD, 2421/5421, Gray, Excess-3, ASCII/EBCDIC/Unicode, parity, Hamming) as a separately tested package.
6. Establish domain-specific data engines for astronomy, formal mathematics/logic, materials science, and financial payoff modeling only after input schemas and benchmark sources are defined.
7. Continue ground-truth adjudication and dataset split integrity. Fine-tuning remains blocked until independent source-family and label-quality exit gates pass.

### Exit gate
The catalog validator and regression tests pass; each capability has an explicit maturity state; no planned or separate-domain entry is described as implemented; and each promoted capability has reproducible fixtures, provenance, independent validation, and documented limitations.

### Validation result — scope taxonomy checkpoint
- Capability catalog: 45 entries, unique IDs, schema validation passed.
- Focused catalog and corpus-integrity regression: 7 passed.
- Full Python regression after taxonomy additions: 1,327 passed, 8 skipped, 129 subtests passed, one expected duplicate-ZIP warning, 191.22 seconds.
- No production parser or analyzer implementation was added in this taxonomy-only checkpoint; planned entries remain explicitly planned.

## Domain acquisition and implementation checkpoint — 2026-12-15

### Acquired domain datasets
- 80 normalized domain records were acquired into the EC2 research corpus: ten each for binary stars (Gaia DR3 non-single-star table), binary pulsars (ATNF PSRCAT), binary alloys (Zenodo dataset), binary compounds (PubChem), and first-party reference vectors for binary arithmetic, relations, trees, and binary-option payoff scenarios.
- The four scientific/observational groups are source-derived records; the four formal/finance groups are explicitly synthetic reference vectors. The binary-option samples are not market quotes.
- No security labels were assigned. These records are not vulnerability training examples.
- Raw source material remains in the external EC2 research area. Gaia, ATNF, Zenodo, and PubChem licensing/provenance must be reviewed per source before redistribution or model training. PubChem explicitly notes that contributor-specific terms may apply.

### New artifact corpus generated and exercised
- Ten eBPF ELF objects were generated, statically decoded by Morrow, and independently identified as Linux BPF ELF by readelf.
- Ten Intel HEX, ten Motorola S-record, ten UF2, and ten DTB fixtures were generated. All 40 were routed through Morrow's static firmware parsers. GNU objcopy independently round-tripped the 20 Intel HEX/S-record fixtures; dtc independently parsed/decompiled all ten DTB fixtures. UF2 currently has parser/regression validation but no second independent oracle in this batch.
- Ten JVM classfiles and ten JARs were generated with JDK 21. Morrow parsed all ten classfiles and all ten JARs; JAR inspection is bounded, validates CRCs, and does not extract or execute members.
- Ten ELF shared libraries were generated and analyzed by Morrow; readelf independently confirmed the ELF ET_DYN type.
- Ten COFF objects and ten static archives were generated and parsed by Morrow. Each COFF fixture parsed as x86_64 with six sections and sixteen symbols; each archive parsed with one COFF member. Independent deep differential qualification remains pending.
- Ten universal Mach-O object containers were generated with x86_64 and arm64 slices; Morrow identifies two slices (ARM64 and x86_64) in all ten, and file(1) independently confirms universal containers. Per-slice offset/size differential review remains pending.
- Ten real Xbox 360 XEX2 samples were downloaded from the ParseXboxMetadata example corpus. Their SHA-1 hashes match the upstream README; Morrow parsed all ten fixed headers, optional-header tables, and security-info extents. Decryption, decompression, signature verification, and wrapped-PE extraction are not implemented.
- An Original Xbox XBE parser now validates fixed-header fields, certificate bounds, section tables, raw/virtual ranges, and debug/retail XOR entry-point candidates. Seventeen synthetic regression cases pass. One real NXDK triangle XBE has also been independently identified and parsed (seven sections, certificate/title, retail entry-point candidate); nine more real samples are needed for the ten-sample target.
- Ten DOS COM-style raw images and ten PIC code fragments were generated. COM remains an extension-hinted, low-confidence candidate because the format has no identifying magic; raw PIC fragments still require an explicit architecture/mode and a dedicated analyzer.
- Third-party binaries and generated artifacts remain outside Git. Repository changes contain analyzers, tests, and capability evidence rather than bulk executable files.

### Implemented code paths
- Added domain_data_engine.py for BCD 8421, Aiken 2421, weighted 5421, Excess-3, Gray code, ASCII/EBCDIC/UTF-16, parity, Hamming(7,4), Intel HEX, S-record, UF2, DTB/FDT, relation properties, binary-tree analysis, two-element formulas, orbital constraints, and cash-or-nothing payoff calculations.
- Added coff_archive_engine.py for bounds-checked COFF objects and System V/GNU ar archives. Thin archives are explicitly not expanded.
- Added ebpf_engine.py for static eBPF instruction decoding, branch-bound checks, register checks, and helper-call inventory. It never loads a program into the kernel.
- Added jar_engine.py for bounded ZIP/JAR/APK container inspection, CRC checks, member limits, and path-anomaly reporting without extraction.
- Added jvm_class_engine.py for JVM constant-pool, hierarchy, field, method, Code-attribute, and source-file parsing.
- Added xex_engine.py for bounded XEX2 fixed-header, optional-header, and security-info extent parsing; no decryption or decompression is performed.
- Added xbe_engine.py for Original Xbox header, certificate, section, and encoded-entry-point metadata parsing; signature verification is not implemented.
- Wired the new analyzers into CorrelationEngine; firmware, eBPF, object, archive, JVM, and ZIP container paths use format-specific static analysis and skip native executable tooling where no native image mapping is supplied.
- Added a low-confidence COM candidate path based only on an explicit .com filename hint. It is not a definitive file-type detector.

### Regression evidence
- Full suite after XEX2 and XBE implementation: **1,654 passed, 8 skipped, 2 expected duplicate-ZIP warnings, and 129 subtests passed** in 188.44 seconds.
- XEX2-specific suite: **19 passed**; XBE-specific suite: **17 passed**. Both are included in the 1,654-test full-suite result.
- COM candidate tests were included in the full passing suite; the real ten-file COM corpus remains extension-hint-only and is not treated as definitively identified.
- Previous taxonomy checkpoint baseline: 1,327 passed, 8 skipped, and 129 subtests. The current full-suite result supersedes that baseline.
- Ten-sample batches are smoke-test evidence, not format qualification. No universal reverse-engineering or zero-day-detection claim is implied.

### Next execution order
1. Rerun the full Python suite after the COM hint and catalog updates; verify clean working tree and remote synchronization.
2. Validate the ten real COFF objects and ten ar archives against Morrow and an independent object/archive reader; add real-object fixtures to the differential report.
3. Validate all ten universal Mach-O samples through Morrow's slice parser and compare per-slice CPU types, offsets, sizes, and alignment with file(1) or another independent parser.
4. Add JVM classfile validation against javap across multiple classfile versions and extend JAR analysis to bounded per-class parsing and signature metadata.
5. Acquire real, rights-cleared XBE samples; then add real-world, redistributable legacy samples for a.out, NE, and LE/LX. XEX2 now has ten real samples. Do not synthesize proprietary console headers and treat them as real samples.
6. Add architecture-explicit raw PIC analysis and investigate core-dump and kernel-module fixtures without loading or executing them.
7. Complete license review and record source-specific attribution/redistribution terms. Keep all third-party samples out of Git until rights are established.
8. Build the per-capability scorecard and independent ground-truth sets. Keep fine-tuning disabled until source-family split and label-quality gates pass.

**Decision:** implementation has expanded materially, but coverage remains partial. The next acceptance bottleneck is independent validation of real artifacts and semantic security ground truth, not merely increasing the number of generated files.


### Live data acquisition checkpoint (2026-12-15)

- Added a repeatable live refresh for Gaia DR3 SB1, ATNF PSRCAT, Zenodo binary-alloy records, and PubChem compound properties.
- Acquired 40 fresh records (10 per domain) plus raw-source snapshots and SHA-256 provenance.
- Added a validator that enforces per-domain counts, snapshot integrity, unique identities, and an explicit no-training/no-security-label guardrail.
- Zenodo record 7540840 declares CC-BY-4.0; Gaia/ESA, ATNF and PubChem source-specific terms still require review.
- This is a data-ingestion milestone only; it does not qualify scientific engines or make the records security-training data.

### Binary-code implementation checkpoint (2026-12-15)

- Implemented strict 8421 BCD, 2421/5421 weighted codes, reflected Gray, Excess-3, ASCII, EBCDIC CP037, UTF-8/UTF-16, byte-level even parity, Hamming(7,4), and opaque BLOB byte preservation.
- Added deterministic byte-level corpus generation: ten fixtures per code capability (weighted codes have ten per weighting scheme), with SHA-256 provenance.
- Added round-trip, invalid-codeword, parity-corruption, and Hamming single-bit-correction tests.
- Generated fixtures are not upstream binaries or vulnerability-labelled training data.

### 45-capability evidence checkpoint (2026-12-15)

- The 45×10 target is 450 domain-appropriate evidence units. The current ledger records 411 units across 40 capabilities; five capabilities have zero verified units: a.out, NE, LE/LX, kernel modules and core dumps.
- These counts intentionally separate upstream binaries, generated byte fixtures, live observational/materials records, and synthetic formal vectors. They are not interchangeable and do not establish production qualification.
- XBE has one real upstream sample plus ten synthetic parser fixtures; nine additional real XBE samples remain necessary for a ten-real-sample target.
- The machine-readable matrix is docs/SCOPE_45X10_STATUS.md and training_data/manifests/scope_45x10.json.


### Legacy executable parser and real-sample checkpoint (2026-12-15)

- Added PDP-11 16-bit a.out, NE, and LE/LX bounded structural parsers plus regression tests.
- Parsed one real PDP-11 OMAGIC sample, one real NE sample, and five real LE/LX samples; malformed/truncated inputs remain explicit negative cases.
- Corrected corpus taxonomy: two VAX artifacts are ELF relocatable objects, not a.out. The 45×10 ledger records three a.out and twelve ELF upstream units.
- Added Intel HEX / Motorola S-record parser and nine tests; two real Intel HEX samples parsed, incomplete S-record sample rejected.
- Added EM_PPC64 mapping and regression coverage.
- Added a second unique XBE artifact; one sample parses and one is a malformed negative.
- The pinned upstream corpus contains 53 artifacts with unknown redistribution license; binaries remain local-only.
- Full suite before this parser batch: 1,941 passed, 8 skipped, 129 subtests passed. Re-run full suite after this batch is the release gate.


### Secondary S-record and XBE acquisition checkpoint (2026-12-15)

- Added five pinned upstream S-record samples from jack-mil/srec; lab11 and lab12 parse successfully (65 and 75 data bytes), while three checksum-invalid records remain negative evidence.
- Added a third unique XBE sample from xboxrecomp; Morrow parses one section without warnings. Two XBE samples now parse; one remains malformed.
- Updated the 45×10 evidence ledger to 462 units. S-record upstream corpus is 6/10; XBE upstream corpus is 3/10. Generated fixtures remain a separate evidence class.
- S-record source licensing remains unknown; XBE repository is MIT but binary-level reuse still needs review.


### S-record corpus and parser checkpoint (2026-12-15)

- Acquired 11 unique upstream S-record files from seven repositories at pinned commits; all hashes verified.
- Morrow accepts 10/11; one mixed S1/S2 stream is retained as a strict-parser negative case. Combined inventory: 17 upstream candidates, 12 accepted and five negative cases.
- Corrected S5/S6 count-record handling so the count-record address width is not coupled to S1/S2/S3 data-record width; added regression tests.
- Updated the 45×10 ledger to 473 evidence units. This is a heterogeneous evidence count, not a count of 473 valid executable binaries or vulnerability labels.
- Next: XBE remains below ten real upstream binaries; prioritize acquiring and validating genuine Xbox XBE artifacts, then close a.out/NE/LE-LX and kernel-module/core-dump shortfalls.


### XBE compiled-source corpus checkpoint (2026-12-15)

- Built ten unique XBE files from XboxDev/nxdk commit 848bc0e9b4cfbc07905b95acd63d7a08f82f89dc; all ten are recognized by file(1) and parsed by Morrow with four sections and no warnings.
- These are locally compiled binaries from upstream sample source, not ten downloaded retail/game executables. No binary was executed.
- Added a pinned rebuild script and SHA-256/parser manifest. License and redistribution review remains open.
- Updated evidence ledger to 483 units; the XBE domain now has three downloaded upstream candidates, ten compiled-source binaries and ten generated fixtures, all evidence classes kept separate.


### Legacy executable fixture checkpoint (2026-12-15)

- Generated seven PDP-11 a.out, eight NE and five LE/LX binary fixtures; all 20 passed Morrow's corresponding parsers and have unique hashes.
- Evidence totals for a.out, NE and LE/LX now reach ten when combined with upstream samples. Upstream breadth remains 3/2/5 and must not be described as ten real upstream binaries.
- Added reproducible fixture generator and hash/parser manifest. These fixtures are parser regression evidence, not vulnerability labels or independent ground truth.
- Remaining below ten: kernel modules (3) and core dumps (7).


### Kernel-module analysis checkpoint (2026-12-15)

- Implemented KernelModuleAnalyzer for bounded static ELF ET_REL module metadata and section inventory.
- Added four parser tests; all pass.
- Generated seven synthetic module-shaped ELF fixtures across six architecture IDs; all parse and have unique SHA-256 hashes. They are not claimed loadable.
- Three upstream .ko candidates remain to be independently checked with this engine. No module was loaded or executed.
- The only remaining below-ten capability is core dumps (7/10).


### Core-dump parser checkpoint (2026-12-15)

- Implemented CoreDumpAnalyzer for bounded ELF ET_CORE PT_NOTE/PT_LOAD parsing and note inventory.
- Added four regression tests; all pass.
- Generated three synthetic ELF core fixtures across x86-64, AArch64 and RISC-V; all parse with unique hashes. Seven upstream dump candidates remain separately counted.
- All 45 capability entries now meet ten domain-appropriate evidence units (513 total). This does not imply ten upstream binaries per format, production qualification or vulnerability labels.
- Remaining major qualification work: upstream kernel-module validation, Windows minidump semantics, register-state decoding, parser differential testing and independent vulnerability adjudication.


### Live scientific/materials refresh checkpoint (2026-12-16 local date)

- Refreshed 40 observational/materials records: 10 Gaia DR3 SB1, 10 ATNF binary pulsars, 10 Zenodo binary-alloy records and 10 PubChem compound records.
- Validated the manifest and all raw snapshot SHA-256 values. Raw snapshots and normalized JSONL remain on the EC2 research volume outside Git.
- Committed a sanitized provenance manifest. Records remain unreviewed, training-ineligible and not vulnerability labels; source licensing review is still required.

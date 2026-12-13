# 9R0JE6T-R10T Forensic Reverse-Engineering Platform — Capability Matrix
**Document Version:** 1.1.0-phase4.1-verified  
**Author:** Principal Reverse Engineering Architect  
**Date:** 2026-10-27  

---



## Current unified-runtime operational status (2026-12-10)

The historical capability entries below describe individual engines and
integrations; they do not imply that every entry is wired into the unified
controller. The controller's per-run capability manifest is authoritative for
what is executable in a given investigation.

| Operational status | Meaning |
|---|---|
| available | An internal adapter is registered and can be selected by the runtime. |
| implemented_but_unwired | Code or catalog metadata exists, but no runtime adapter is registered. |
| unsupported | The requested operation or target is explicitly unsupported. |
| blocked_by_policy | An execution policy intentionally denied the operation. |
| failed | An invoked adapter failed during this investigation. |
| not_run | Available work was not selected or the investigation budget ended first. |

The unified controller is static-only. Dynamic intent is descriptive and is
reported as blocked_by_policy; it is not an authorization grant. The legacy
HIL workflow's bounded in-memory micro-visor is a separate path and does not
execute the target as an operating-system process.

Session checkpoints are persisted locally in SQLite/WAL and hash-chained.
Schema-v2 writes bind their embedded version to the database row; the
reader/writer enforce bounded finite JSON and checkpoint hashes. Legacy
schema-v1 records remain readable as history but are not resumable. Resuming a
v2 session requires matching normalized intent, capability registry (including
per-command replay classification), execution policy, target path/SHA-256/size,
tenant, and allowed-root scope. Each command intent is journaled before
dispatch, and a result checkpoint is saved before its outcome event. On
recovery, completed results close missing outcome events; only a matching,
explicitly safe-repeat read-only command may be repeated. Unclassified or
changed command behavior is marked uncertain and blocks automatic replay.
Exactly-once execution is not claimed, and synchronous in-process commands
cannot currently be forcibly preempted mid-call.

## 1. Maturity Classification Definitions

Every capability in this matrix is classified into exactly one of seven rigorous engineering tiers:

| Maturity Status | Definition & Verification Requirement |
|:---|:---|
| `verified` | **Production-grade & independently proven.** Fully implemented, deterministic output, validated against real binary fixtures, with passing unit, integration, and differential regression tests. |
| `implemented` | **Functional internal implementation.** Code executes cleanly and produces correct semantic results, but has not yet undergone differential validation against external ground truth. |
| `adapter` | **External tool integration layer.** Dispatches work to an independently installed third-party tool (e.g., Ghidra, IDA, Rizin) and translates outputs into unified schema. Fails safely and reports `external_binary_installed: False` when the host tool is absent. |
| `heuristic` | **Probabilistic or rule-based inference.** Generates findings with explicit non-confirmed confidence scores (`Possible` / `Theoretical`) and supporting evidence; never labels unverified symbolic/concolic hypotheses as `Confirmed`. |
| `experimental` | **Active research & development.** Core logic exists and runs, but API contracts, memory behavior, or edge cases are subject to active refinement. |
| `simulated` | **Mock / In-memory adapter.** Emulates external service contracts (e.g., in-memory Firestore or mock JWT auth) for local testing without network services. Startup fails closed if accidentally configured for production. |
| `unsupported` | **Documented limitation.** Format, architecture, or technique is explicitly recognized but currently rejected fail-closed with a typed error. |

---

## 2. Comprehensive Capability Matrix

### Category 1: Binary Formats & Loaders
| Capability | Implementation File & Symbol | Actual Backend | Dependencies & Limitations | Relevant Tests | Status | Evidence Required to Advance |
|:---|:---|:---|:---|:---|:---:|:---|
| **PE32 / PE32+ (x86/x64)** | `reverse_forge/pe_analyzer.py`, `rust_core/src/parsers.rs` | Custom zero-copy parser & `pefile` | Requires valid DOS & PE headers. Truncated headers rejected safely. | `test_phase1_pe.py`, `test_phase91_100` | `verified` | Real Windows kernel drivers / packed PE differential fuzzing. |
| **ELF32 / ELF64 (x86/ARM/MIPS/RISC-V)** | `reverse_forge/elf_macho_analyzer.py`, `rust_core/src/elf_macho_deep.rs` | Custom ELF header & section parser | Supports standard SysV & GNU extensions. Relocations parsed zero-copy. | `test_phase2_elf.py`, `test_phase191_200` | `verified` | Stripped binaries with corrupted section headers. |
| **Mach-O (Fat / Universal / ARM64)** | `reverse_forge/elf_macho_analyzer.py` | Python struct unpacker | Fat binaries unpacked per architecture; dyld shared cache not supported. | `test_phase2_elf.py` | `implemented` | Real macOS/iOS kernel cache differential test. |
| **Universal 26-Family Formats** | `reverse_forge/ida_universal_formats.py` | Format magic & header validator | Covers DEX, JVM, WASM, GameBoy, Amiga, PRG, COFF. | `test_phase221_230_ida_universal_formats.py` | `verified` | Corrupted container fuzzing across all 26 formats. |

### Category 2: Disassembly & Instruction Decoding
| Capability | Implementation File & Symbol | Actual Backend | Dependencies & Limitations | Relevant Tests | Status | Evidence Required to Advance |
|:---|:---|:---|:---|:---|:---:|:---|
| **x86/x64 Disassembly** | `rust_core/src/disasm.rs`, `reverse_forge/function_indexer.py` | Native linear sweep & recursive descent with length-decoding table | Pure native decoder; uses Capstone when installed. | `test_phase86_90_rust_native_core.py` | `verified` | Differential instruction decode test vs Capstone/Zydis on 10,000 random instructions. |
| **ARM / Thumb / AArch64** | `reverse_forge/disassembler_adapter.py` | Capstone adapter / internal heuristic | Requires `capstone` package for full mnemonic decoding. | `test_phase17_18_decompiler_alias.py` | `adapter` | Test on ARM64 macOS & Linux userland fixtures. |
| **Sleigh Multi-Arch Lifter** | `rust_core/src/sleigh_multiarch_lifter.rs` | Ghidra Sleigh processor specifications | Pure Rust emulation of Sleigh semantics for x64, ARM64, RISC-V. | `test_phase191_200` | `experimental` | SMT equivalence check of lifted P-Code vs hardware semantics. |

### Category 3: Intermediate Representation (IR) & Decompilation
| Capability | Implementation File & Symbol | Actual Backend | Dependencies & Limitations | Relevant Tests | Status | Evidence Required to Advance |
|:---|:---|:---|:---|:---|:---:|:---|
| **Ghidra P-Code Lifting** | `rust_core/src/pcode_ssa.rs` (`lift_bytes_to_pcode_blocks`) | Safe Rust instruction-to-PCode lifter | Supports basic arithmetic, branches, loads, stores, calls, returns. | `test_phase86_90_rust_native_core.py` | `verified` | Comprehensive x86 opcode lifting suite covering SSE/AVX. |
| **Heritage SSA & Varnode Renaming** | `rust_core/src/pcode_ssa.rs` (`run_heritage_ssa`) | Cytron SSA construction algorithm | Single-function scope; phi-placement computed via dominance frontiers. | `test_phase86_90_rust_native_core.py` | `verified` | Complex irreducible control-flow graph validation. |
| **High-Level C Pseudocode Generation** | `rust_core/src/pcode_ssa.rs`, `reverse_forge/unified_decompiler.py` | Structured control reconstruction | Emits readable C-like pseudocode. Does not guarantee strict semantic re-compilability. | `test_phase201_210` | `implemented` | Re-compilation of generated C pseudocode back to binary matching original CFG. |
| **External Ghidra / IDA / Rizin / Cutter Bridges** | `reverse_forge/ghidra_bridge.py`, `reverse_forge/tool_installer.py` | Subprocess & script bridges (`analyzeHeadless`, `ida64`, `rizin`, `cutter`) | Requires external host binaries on `PATH`. `tool_installer.py` and `cli.py doctor` explicitly report `external_binary_installed` vs internal fallback status. | `test_phase3_pipeline.py`, `test_security_regressions.py` | `adapter` | CI matrix job with pre-installed Ghidra 11.2 / Rizin running headless analysis. |

### Category 4: Data Flow, Taint & Vulnerability Research
| Capability | Implementation File & Symbol | Actual Backend | Dependencies & Limitations | Relevant Tests | Status | Evidence Required to Advance |
|:---|:---|:---|:---|:---|:---:|:---|
| **Memory Dataflow / RIP-Relative Globals** | reverse_forge/whole_binary_function_indexer.py (build_got_slot_metadata); reverse_forge/recursive_disassembler.py (67h/EIP decode); reverse_forge/stack_delta_analysis.py (analyze_cfg_stack_deltas); reverse_forge/memory_dataflow.py (analyze_memory_dataflow); reverse_forge/interprocedural_memory_effects.py (summarize_interprocedural_memory_effects) integrated in AnalysisCommandRegistry | Byte-level CFG may/must reaching definitions, overlap aliases, exact x64 RIP-relative effective addresses, and CFG-joined must-alias LEA/copy/add/sub stack/global pointer facts when all predecessors agree exactly | RIP resolution requires exact instruction VA and encoded bytes/size. x64 EIP-relative addressing with the 67h address-size override is resolved with exact prefix bytes and instruction length, truncating and zero-extending the effective address to 32 bits. RSP/ESP-relative accesses are normalized only with converged CFG stack-delta evidence and identical predecessor states. Bounded interprocedural global may-read/write summaries propagate across recovered direct calls. ELF64 x86-64 GLOB_DAT/JUMP_SLOT GOT slots and PLT indirect reads are annotated with symbol/relocation provenance; PT_DYNAMIC flags classify eager binding versus lazy-binding possibility and GNU_RELRO coverage is reported per slot. Runtime pointer values and symbol interposition remain unknown. GOTPCREL instruction-relocation mapping, x86 16-bit address-size override, conflicting or missing predecessor facts, heap lifetimes, escaped-pointer identity, and unknown external/indirect callees remain unresolved. | test_phase_w_memory_dataflow.py and test_stack_delta_analysis.py including compiled ELF fixtures | integrated_heuristic | PE/Mach-O relocation-aware memory state, GOTPCREL code-relocation mapping, runtime symbol-interposition analysis, x86 16-bit address-size override, heap-object identity/lifetimes, and architecture differential validation. |
| **Fine-Grained Taint Tracking** | reverse_forge/fine_grain_taint_engine.py; reverse_forge/analysis_orchestrator.py (analyze_taint_flows) | UIL register/memory propagation with bounded function summaries; runtime adapter is wired after function analysis and contributes heuristic nodes/edges to the evidence graph | Bounded to 12 functions / 50,000 instructions; x64/Win64, ARM64, MIPS; CFG may-taint joins without branch-predicate evaluation; candidates require manual validation. | test_phase23_24_taint_and_bindiff.py; test_phase17_evidence_graph.py; test_analysis_orchestrator.py | integrated_heuristic | CFG-aware taint joins, alias-aware memory state, and ground-truth source/sink precision/recall. |
| **Datalog Value-Set Analysis (VSA)** | reverse_forge/datalog_vsa_engine.py (DatalogVSAEngine); reverse_forge/analysis_orchestrator.py (analyze_value_sets, validate_value_set_targets) | Strided intervals plus fixed-point points-to propagation; integrated after function analysis, structurally checked against recovered executable sections/function entries/CFG blocks/instructions, then consumed by evidence-graph construction | Unified adapter is bounded to 12 functions / 50,000 instructions and x64. Recovered CFG blocks now use bounded forward register-state joins and conservative loop widening; functions without CFG data use linear fallback. ELF64 little-endian x86-64 read-only and PT_GNU_RELRO pointer slots are statically mapped, including R_X86_64_RELATIVE, defined-symbol R_X86_64_64, and defined-symbol GLOB_DAT/JUMP_SLOT resolution. Memory-table budgets discard partial images. PE/Mach-O, 32-bit relative-offset tables, and branch-feasibility proofs remain unsupported. Candidate edges are heuristic and never rewrite authoritative CFG/call graph data. | test_vsa_runtime_integration.py (including compiled ELF fixture); test_phase32_35_final_upgrade.py; test_analysis_orchestrator.py | integrated_heuristic | PE/Mach-O relocation-aware table extraction, 32-bit relative-offset tables, architecture-specific lifters, and ground-truth target precision/recall. |
| **Rust VSA Vulnerability Scanner** | rust_core/src/taint_vsa_vuln_scanner.rs; reverse_forge/taint_vsa_vuln_scanner.py | Strided interval domain and sink-pattern scanner | Separate scanner path; not the same runtime adapter as DatalogVSAEngine. | test_phase191_200; test_phase27_28_zeroday_and_patch_verifier.py | implemented / heuristic | Complex multi-dereference heap pointer tracking and Juliet corpus validation. |
| **CWE Pattern Vulnerability Scanner** | `reverse_forge/taint_vsa_vuln_scanner.py` | Sink-pattern rules (CWE-120, CWE-134, CWE-416) | Heuristic matching against dangerous API sinks and unbounded copies. | `test_phase27_28_zeroday_and_patch_verifier.py` | `heuristic` | Validation against Juliet C/C++ synthetic test suite. |
| **Concolic & Symbolic Hypothesis Engine** | `reverse_forge/concolic_engine.py`, `reverse_forge/pipeline.py` (`ConcolicSymbolicOrchestrator`) | Z3 / internal SMT solver over modeled constraints | Evaluates symbolic models and reports findings as `Possible` / `Theoretical (Unverified Heuristic — Requires Real Crash Reproduction)` (never `Confirmed`). | `test_phase4_authorization_bypass.py`, `test_phase66_70_eternal_upgrade.py` | `heuristic` | Concrete crash reproduction in isolated target execution harness. |

### Category 5: Dynamic Analysis & Micro-Visor
| Capability | Implementation File & Symbol | Actual Backend | Dependencies & Limitations | Relevant Tests | Status | Evidence Required to Advance |
|:---|:---|:---|:---|:---|:---:|:---|
| **Under-Constrained Micro-Visor** | `rust_core/src/visor.rs` (`RustMicroVisor`), `reverse_forge/underconstrained_visor_engine.py` | Zero-copy x86-64 in-memory instruction emulator | Auto-pages unmapped memory faults; bounded instruction step limit; does not execute target binary on host OS. | `test_phase86_90_rust_native_core.py`, `test_phase81_85_transcendent_gap_breakers.py` | `verified` | Fuzz testing with hostile, self-modifying instruction loops. |
| **Sandbox Profile & Runner Script Synthesis** | `reverse_forge/dynamic_sandbox.py`, `reverse_forge/pipeline.py` (`_stage_7`) | Generates `.wsb`, `.ps1`, `posix_isolated_runner.sh`, and `frida_telemetry.js` | Requires mandatory single-use HIL `ApprovalGrant`. Synthesizes confinement profiles/scripts in workspace without executing the binary on the host. | `test_phase4_behavioral.py`, `test_phase4_authorization_bypass.py` | `verified` | Linux seccomp / cgroups v2 kernel-isolated live execution fixture. |

### Category 6: Intent-Driven Investigation & Orchestration
| Capability | Implementation File & Symbol | Actual Backend | Dependencies & Limitations | Relevant Tests | Status | Evidence Required to Advance |
|:---|:---|:---|:---|:---|:---:|:---|
| **Intent Compilation & Workflow** | `reverse_forge/intent_engine.py`, `reverse_forge/investigation_workflow.py` | 8-objective compiler & 9-stage adaptive lifecycle | Bounded execution budget; evidence provenance chain for each stage; Stage 6 labeled `[In-Memory Emulation]`. | `test_intent_investigation_platform.py` | `verified` | Multi-objective investigation on CTF challenge binaries. |
| **Rust Native Intent FFI** | `rust_core/src/workflow_intent_engine.rs` | Safe Rust zero-copy classifier with C-ABI export | Zero heap allocations; regex-free token scoring in <0.3 ms. | `cargo test`, `test_intent_investigation_platform.py` | `verified` | Fuzzing intent engine with 10,000 adversarial operator prompts. |
| **Human-in-the-Loop (HIL) Safety Gate** | `reverse_forge/investigation_workflow.py` (`submit_hil_decision`, `_run_stage6_dynamic_execution`) | `CentralAuthorizationBoundary` + TOCTOU SHA-256 check | Blocks dynamic execution unless approved with a valid single-use `ApprovalGrant`. | `test_phase4_authorization_bypass.py`, `test_intent_investigation_platform.py` | `verified` | Penetration test attempting to bypass gate via prompt injection. |

### Category 7: Identity, Authorization & Cloud Services
| Capability | Implementation File & Symbol | Actual Backend | Dependencies & Limitations | Relevant Tests | Status | Evidence Required to Advance |
|:---|:---|:---|:---|:---|:---:|:---|
| **Central Execution Authorization Boundary & Single-Use HIL** | `reverse_forge/authorization.py` (`CentralAuthorizationBoundary`, `HILKeyRing`, `ApprovalIssuer`, `SQLiteAtomicGrantConsumptionStore`, `FirestoreTransactionalGrantConsumptionStore`) | Unified TOCTOU policy boundary, separated grant issuance/verification, key rotation, and atomic persistent single-use grant consumption | Fails closed on missing/weak keys or storage errors. Revalidates on-disk SHA-256 before execution. Single-use consumption persists across threads, processes, and restarts in SQLite WAL (verified) and Firestore transactional store (verified via atomic fake). | `test_phase4_authorization_bypass.py` (29 tests) | `verified` | Live multi-region Cloud Firestore transactional replay test & cloud KMS integration. |
| **Scope Authorization Ledger** | `reverse_forge/provenance.py` (`ScopeLedger`), `pipeline.py` | Canonical realpath & action-permission matrix | Strict default deny; requires explicit permissions for `DYNAMIC_SANDBOX`, `NETWORK_ACCESS`, `MODIFY_ARTIFACT`. Autonomy level cannot bypass security gates. | `test_security_regressions.py` | `verified` | Symlink escape & path traversal penetration test suite. |
| **Local Simulation Persistence** | `reverse_forge/firebase_sync.py` (`LocalSimulationPersistenceAdapter`) | In-memory tenant-isolated store | Fully isolated per-tenant namespaces; returns `local-sim://` URIs; enforces strict ID/path validation; strictly separated from production Firestore. | `test_firebase_sync.py`, `test_phase4_e2e_acceptance.py` | `simulated` | Durable local SQLite/duckdb adapter implementation. |
| **Production Firestore & Storage Adapter** | `reverse_forge/firebase_sync.py` (`ProductionFirestoreStorageAdapter`) | Google Cloud Firestore (2.34.1) & Cloud Storage (3.17.1) SDKs | Enforces principal-derived tenant scoping, document `tenant_id` ownership verification, path/ID validation, and typed `PersistencePermissionError` / `PersistenceUnavailableError` separation. | `test_phase4_e2e_acceptance.py`, `test_phase4_auth_hardening.py` (mocked SDK clients) | `implemented` (Live GCP credentials absent in test env) | Integration test against live Firebase project in cloud CI. |
| **JWT Bearer Token Authentication & Sealed Contexts** | `reverse_forge/firebase_sync.py` (`FirebaseAuthManager`, `AuthUserContext`, `SharedRevocationStore`) | Cryptographic `RS256`/`ES256`/`HS256` verification, algorithm/key compatibility checks, and HMAC `_verification_seal` | Defaults to `["RS256"]`; blocks algorithm confusion; rejects unknown roles and malformed claim types; prevents direct `AuthUserContext(is_verified=True)` forgery; persists revocations in `SharedRevocationStore` (SQLite WAL). | `test_phase4_auth_hardening.py` (51 tests), `test_firebase_sync.py` (26 tests) | `verified` | Production verification with live Google Cloud Identity Platform JWKS. |
| **Native Multi-Backend & Cache Invalidation** | `reverse_forge/native_rust_bridge.py` (`NativeRustAccelerator`) | Dynamic `RUST_NATIVE`, `C_FALLBACK`, or `PURE_PYTHON` | Cryptographic SHA-256 fingerprinting incorporating source, compiler versions, build flags, architecture, and ABI specification (`_validate_abi`). Packaged inside wheel for out-of-tree execution. | `test_phase4_auth_hardening.py`, `test_differential_analysis_validation.py` | `verified` | Multi-architecture cross-compilation matrix (ARM64/Linux). |


## 8. Benchmarking and empirical evaluation

| Capability | Implementation | Operational behavior | Limitation | Status |
|---|---|---|---|---|
| Unified static investigation benchmark | reverse_forge/benchmark_harness.py; morrow benchmark | Records first invocation, warmups, repeated-run wall/CPU timings, command outcomes, target identity, and environment in JSON. | Does not control OS page cache; timings are not accuracy or competitive-parity claims. | implemented |
| Specialized A/B and native microbenchmarks | reverse_forge/ab_benchmarker.py; ab-bench; rust-bench | Measures specific parser variants and native/Python operations. | Results are scoped to the tested operation and fixture; not a whole-product benchmark. | implemented |
| Oracle-backed analysis accuracy benchmark | Ground-truth corpus workflows and compiled fixtures | Validates selected parser, CFG, VSA, and native behaviors. | Full multi-dimensional precision/recall harness across all analysis families remains open. | partial |


## 2026-12-14 capability clarification — natural-language intent compiler

The current `reverse_forge/intent_engine.py` is a deterministic keyword-scoring intent classifier and investigation-specification compiler. It is **not** a complete natural-language grammar parser or natural-language-to-code system.

- Objective set: eight keyword-mapped investigation classes plus GENERAL_RECON fallback.
- Classification: substring keyword scoring; multiword phrases receive greater weight.
- Missing semantics: word-boundary tokenization, clause composition, negation, slot extraction, ambiguity/contradiction handling, source-span provenance and typed IR validation.
- Safety concern: the token `trace` is used for static data-flow vocabulary and also sets the dynamic-intent flag. Static trace requests can therefore be over-classified as dynamic intent.
- Authority: Python classifier remains the default authority; native Rust classification is optional shadow/opt-in behavior and must not grant permissions.
- Target architecture: deterministic natural grammar → typed intent IR → validated bounded capability DAG. No arbitrary shell/source-code generation or execution.

The implementation plan and acceptance criteria are in [EXECUTION_RECONSTRUCTION_2026-12-14.md](EXECUTION_RECONSTRUCTION_2026-12-14.md). This work is a stable product capability, not an experimental feature.


## Rust-first natural-language compiler — implementation checkpoint

The deterministic Rust compiler is implemented in `rust_core/src/natural_language_compiler.rs` and exposed through `rf_rust_intent_compile`. The existing Python-facing intent compiler invokes the Rust implementation first when the native backend is available; Python remains a temporary compatibility fallback.

Supported in this increment: bounded tokenization, objective phrase recognition, conjunctions, alternatives, negation, explicit dynamic-execution intent, static-only constraints, ambiguity reporting, clarification gating and registry-backed capability IDs.

Not yet complete: target selectors, evidence/format/architecture slot constraints, resource-budget clauses, typed dependency edges, held-out NLP accuracy and safety qualification.

The compiler emits a plan only. It does not emit executable code, shell commands or dispatch capabilities. Explicit dynamic intent still requires a separate HIL authorization decision.

## Legacy GUI authorization boundary update

Investigation compile/start, job/status reads and the high-impact pipeline/cloud-sync/force-exec/debugger actions now enforce verified identity, tenant/owner binding and POST semantics where state changes occur. Signed HIL authorization remains mandatory for force-exec. Background jobs persist owner and tenant metadata in the local manager.

This is not a blanket claim that all GUI routes are secure. The remaining route inventory still requires individual authentication, object-scope, resource-budget and output-disclosure tests.


## Implementation language and modal security update

New core functionality follows the Rust-first policy. The Rust intent compiler is the preferred native path; Python remains a compatibility adapter until per-capability parity and cross-platform qualification are complete. Assembly is reserved for measured hot paths.

The GUI no longer requires browser-native blocking dialogs for bearer-token or signed HIL-grant entry. It uses the existing in-app modal controls, with password masking for bearer credentials and cancellation support.

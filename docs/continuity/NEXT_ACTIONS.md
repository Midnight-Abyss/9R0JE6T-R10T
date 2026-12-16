# Morrow — Resumable Next-Action Queue

Update statuses and evidence as work proceeds. Do not mark an item complete from code presence alone.

## Latest checkpoint — 2026-12-16, CO-RE target-BTF resolution

- **Main:** `0022fb16cf39a60c79e79dd8fbd93072e58bd0ad`. PR #84 (BTF map definitions), #91 (CO-RE target-BTF resolution), and #92 (CO-RE field/type/enum/bitfield regression coverage) merged.
- **PR #83 CI:** run `49760430834` passed; Python 3.10/3.11/3.12 each reported 2,043 passed, 19 skipped and 129 subtests. Native builds, real-binary qualification, Windows containment and Rust/C passed. iOS run `49760431255` passed; ground-truth run `49760430872` passed PE/ELF/Mach-O.
- **CO-RE main CI:** run `49765920281` failed in all three Python suites on one assertion in `test_core_resolution_requires_target_btf_and_explicit_pointer_size`. Actual resolver result `target_pointer_size_required` is correct for pointer TYPE_SIZE when no pointer width is supplied; test expected the less precise `target_type_size_unavailable`. No implementation failure was identified in the logs. Other native, Rust/C, packaging, PE/ELF/Mach-O and Windows containment jobs passed. iOS and ground-truth push workflows passed.
- **PR #93:** test-only correction merged? No — PR #93 remains open at head `069ed3adcdb70723fa5e67f479d7b79b2bc621a9`; CI run `49848966703` passed all required jobs. Python 3.10/3.11/3.12 each reported 2,048 passed, 19 skipped and 129 subtests. Ground-truth run `49848966568` passed PE/ELF/Mach-O. iOS run `49848966514` passed device/Simulator ARM64, Swift API integration and artifact upload. Pull-request Release Evidence & Provenance was skipped by workflow design. Do not claim post-merge main validation.
- **eBPF/BTF capability:** bounded BTF graph; LOC_PARAM/LOC_PROTO/LOCSEC; canonical alias/qualifier resolution; DATASEC .maps -> VAR -> STRUCT extraction; __uint map attributes; __type key/value metadata; __array inner-map candidates; section-bound checks; BTF.ext CO-RE relocation parsing; conservative local/target BTF resolution for field, type, enum and bitfield relocation classes.
- **CO-RE limitations:** resolver declares `conservative_structural_subset`; it is not a drop-in kernel/libbpf implementation and does not prove verifier equivalence. Need independent bpftool/libbpf oracle comparisons, broad target-BTF fixtures and explicit handling of all relocation edge cases.
- **Typed evidence:** 222 rows, 45 domains, 5/45 qualified (PE, Mach-O, .NET CLR, JVM class, JVM JAR). eBPF remains unqualified: six typed candidates all unknown-license from one source family; zero eligible real-world and zero compiled-upstream samples. Three raw EM_BPF objects and ten generated fixtures remain distinct evidence classes.
- **Readiness:** no formal TRL assigned. Fine-tuning remains disabled; no adjudicated vulnerability-positive/verified-negative ground truth exists.

## P0 — Close PR #93 validation

### NQ-036 — Correct CO-RE pointer-size regression expectation
- **Status:** PR #93 open; test-only assertion changed from `target_type_size_unavailable` to `target_pointer_size_required`. CI run `49848966703` passed all required jobs; Python 3.10/3.11/3.12 each 2,048 passed, 19 skipped, 129 subtests. Ground-truth passed; iOS run `49848966514` passed device/Simulator ARM64, Swift API integration and artifact upload.
- **Acceptance:** PR CI and ground-truth passed. PR CI, ground-truth and iOS qualification passed. Obtain explicit merge authorization, merge only through approved process, and verify post-merge main CI. Do not change resolver behavior to satisfy the incorrect expectation.

## P1 — CO-RE correctness and independent oracle

### NQ-037 — Differential CO-RE validation against bpftool/libbpf
- **Status:** pending. Current resolver is a conservative structural subset.
- **Actions:** pin Linux UAPI and bpftool/libbpf versions; build minimal BTF pairs and .BTF.ext relocation fixtures; compare every supported relocation kind and explicit unsupported state. Include target BTF truncation, duplicate/ambiguous names, FWD-to-STRUCT/UNION, typedef cycles, anonymous members, nested arrays, pointer-size/endianness, signed and unsigned enum values, and bitfields across endianness.
- **Acceptance:** exact oracle agreement for supported cases; explicit unresolved/unsupported for ambiguous or incomplete cases; independent fixture provenance and reproducible pinned toolchain. Never infer kernel verifier equivalence.

### NQ-038 — BPF instruction semantic and abstract-state analysis
- **Status:** pending. Current decoder provides instruction decoding, helper/kfunc/BPF-to-BPF call summaries, stack access bounds, CFG edges and reachability, but no complete verifier-like abstract interpretation.
- **Actions:** add a bounded abstract state for register classes, scalar constants/ranges, pointer provenance, stack initialization, packet/context/map-value bounds and helper-call clobbers. Use a worklist over CFG basic blocks with join/widening and explicit unknown states. Treat subprogram calls, loops, tail calls and unsupported opcodes conservatively.
- **Acceptance:** synthetic fixtures for safe/unsafe stack reads, uninitialized register use, out-of-bounds packet/map access, pointer arithmetic, helper clobbers, branch joins, loops, unreachable blocks and call boundaries. Differential checks against verifier logs only in isolated, explicitly authorized test kernels; never load arbitrary acquired targets. The static result must say it is an approximation, not kernel verifier equivalence.

### NQ-039 — ELF symbol resolution and BPF-to-BPF call graph
- **Status:** pending.
- **Actions:** resolve section symbols, function boundaries, relocations and pseudo-call targets; link call sites to subprogram symbols; preserve unresolved/ambiguous relocation diagnostics and bounded recursion.
- **Acceptance:** compare against readelf/llvm-objdump and compiler-produced objects from pinned licensed sources; no target execution.

## P1 — Licensed eBPF evidence acquisition

### NQ-031 — Acquire licensed upstream eBPF binaries
- **Status:** blocked. Six candidate records have unknown licenses, one source family, zero eligible real-world samples and zero compiled-upstream samples.
- **Actions:** select explicit MIT/BSD/GPL-eligible source files from cilium/ebpf, libbpf-bootstrap, Linux BPF selftests and Aya; pin immutable revisions, per-file SPDX and source hashes; compile at least ten distinct EM_BPF objects across three source families; compare Morrow against readelf, llvm-objdump and bpftool BTF dumps. Never load, attach, test-run or execute targets.

## P1 — Other qualification blockers

### NQ-006 — Resolve Assemblage ELF access
- **Status:** blocked; repository Actions secret HF_TOKEN remains blank and pinned Hugging Face index returned HTTP 404. User action required: add a read-scoped token or authorize another authenticated route.
- **Integrity:** preserve immutable revision `75927b9d8627ec485e5a74022a0d41bfedcc05e7`; expected index SHA-256 `d85a5d51662908827a828b2267356754d896431904a439469006420372d9f4d6`.

### NQ-026 — Symmetry-normalized alloy structure identity
- **Status:** pending. Current provider-specific fingerprints are exact-representation hashes, not crystallographic identity.
- **Actions:** implement spglib-backed canonicalization and cross-source structural matching; retain provenance, coordinate convention and license. Live preview remains unimported.

## P2 — Performance and broader evidence

### NQ-010 — Reproducible worker performance baseline
- **Status:** no benchmark has been measured.
- **Scope:** clean authoritative checkout; worker concurrency 1/2/4; cold/warm runs; p50/p95 latency, throughput, peak RSS, CPU time, queue wait, failures, timeouts and completeness; identical corpus hashes/configuration; at least three repetitions.
- **Cost:** do not restart/provision billable EC2 without explicit need and cost review. Historical EC2 `i-022093c0306a1e251` was last observed stopping, not confirmed stopped.

### NQ-011 — Expand upstream evidence across remaining domains
- **Status:** pending. Prioritize a.out, NE, LE/LX, Intel HEX, kernel modules, core dumps and other fixture-heavy domains. Require immutable source revision, per-file license, SHA-256, independent oracle and evidence-class separation.

### NQ-012 — Learning/evaluation readiness
- **Status:** blocked. Define adjudicated positive/negative vulnerability labels, independent oracles, negative controls, leakage-resistant lineage splits, frozen holdout and non-fine-tuned baseline before fine-tuning.

## Non-negotiable operating rules

- Keep upstream binaries, compiled-upstream artifacts, generated fixtures, malformed fixtures, live datasets and environment samples distinct.
- Unknown-license records do not count as eligible real-world qualification or training data.
- Parser agreement is not vulnerability ground truth.
- Do not execute acquired targets or load them as modules; static parsing and bounded analysis only.
- Never weaken tests to get green CI.
- Do not infer TRL 8 or production readiness from feature counts, corpus size or CI.
- Do not merge, deploy, force-push, delete data or start billable cloud resources without explicit authorization.
- At every substantial checkpoint update STATE.json, NEXT_ACTIONS.md, both continuation handoffs and append EXECUTION_LOG.md.

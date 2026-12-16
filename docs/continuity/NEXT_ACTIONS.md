# Morrow — Resumable Next-Action Queue

Update statuses and evidence as work proceeds. Do not mark an item complete from code presence alone.

## Latest checkpoint — 2026-12-16, after PR #83

- **Main:** `ce6fb3a1e52e6a87b4aa845abf007bca528cfaf6`. PRs #78–#83 merged; no open PRs at snapshot.
- **Merged:** #67–#68 live-preview gate corrections; #69–#70 static eBPF instruction/BTF/CO-RE metadata; #71–#73 synthetic BTF fixture repairs; #74 production NUL termination fix; #75–#82 continuity/readiness updates; #78 bounded BTF graph parser; #79 graph regression coverage and correct signed-INT fixture; #83 BTF location metadata and canonical alias resolution.
- **Typed evidence:** 222 rows, 45 domains, 5/45 qualified (PE, Mach-O, .NET CLR, JVM class, JVM JAR). Evidence classes: 160 upstream binary, 10 compiled-upstream-source, 49 generated fixture, 3 environment sample. eBPF remains unqualified.
- **45×10 scope:** 533 domain-appropriate units. eBPF tracks three raw EM_BPF ELF objects and ten generated fixtures; typed candidates are six unknown-license records from one family, with zero eligible real-world and zero compiled-upstream samples.
- **Live alloy preview:** run `49751035226` passed: 60 acquired rows, 60/60 parser-oracle agreements, 30 CC-BY-4.0 verified and 30 unknown-license, 20 structure-bearing records across three families, 6/45 preview-qualified domains, 282 preview rows. Artifact `16976743894`, SHA-256 `f3d9f4bcb30dd1e0a8c0e77c73f9e8676293f9adf10ec67ce37e56d911d07500`. Preview-only; no manifest mutation.
- **Prior full CI:** post-PR79 main run `49757636249` passed Python 3.10/3.11/3.12 (2,039 passed, 19 skipped, 129 subtests per version), Rust/C, Linux/Windows/macOS x86_64/ARM64 native builds, PE/ELF/Mach-O qualification, Windows containment and Release Evidence & Provenance.
- **PR #83 CI:** run `49760430834` was in progress; all non-regression matrix jobs passed, Python 3.10/3.11/3.12 full suites still running. A prior run on the pre-correction commit failed only because the LOCSEC fixture omitted the FUNC_PROTO void-return edge from its expected edge count; commit `bdad223d87057a24b89fcd21236b9628b2dee7d7` corrected expected count to five.
- **Post-merge main CI:** run `49760594313` in progress; do not claim full CI passed until all Python suites and Release Evidence & Provenance pass.
- **Ground truth:** run `49760593755` passed Linux ELF, macOS Mach-O and Windows PE.
- **iOS:** previous full device/Simulator ARM64 qualification run `49753452854` passed. Fresh post-PR83 main run `49760593542` was still in progress.
- **BTF graph:** bounded nodes/edges and direct references; STRUCT/UNION members/bitfields; INT, ARRAY, ENUM/ENUM64, FUNC/FUNC_PROTO, VAR, DATASEC; canonical TYPEDEF/VOLATILE/CONST/RESTRICT/TYPE_TAG chains; BTF_KIND_LOC_PARAM/LOC_PROTO/LOCSEC; big-endian location metadata. Budgets: 50k nodes, 50k detailed items per node, 200k edges with explicit truncation.
- **Readiness:** no formal TRL assigned. Fine-tuning remains disabled; no adjudicated vulnerability-positive/verified-negative ground truth exists.

## P0 — Verify post-PR83 workflows

### NQ-001 — Complete PR83 full CI and iOS qualification
- **Status:** PR CI `49760430834` and main push CI `49760594313` in progress; main ground truth `49760593755` passed. Main iOS `49760593542` in progress.
- **Acceptance:** all Python 3.10/3.11/3.12 regression suites, native builds, real-binary qualification, containment, Release Evidence & Provenance, iOS device/Simulator boot, XCFramework, Swift API integration and artifact upload pass. Previous iOS run `49753452854` passed all stages.

## P1 — BTF/eBPF implementation closure

### NQ-032 — Support newer BTF location metadata and alias canonicalization
- **Status:** implemented in merged PR #83. CI verification pending.
- **Scope:** BTF_KIND_LOC_PARAM (20), LOC_PROTO (21), LOCSEC (22), known/unknown flag bits, parameter references, function/location-prototype/offset records, big-endian parsing, canonical TYPEDEF/VOLATILE/CONST/RESTRICT/TYPE_TAG chains and cycle states.
- **Acceptance:** PR #83 full CI and post-merge main CI pass; fixtures validate correct/dangling references, alias cycles and big-endian decoding.

### NQ-033 — Decode BTF map definitions and inner-map relationships
- **Status:** pending.
- **Scope:** resolve DATASEC .maps entries through VAR to STRUCT definitions; decode __uint pointer-to-array values for map type, max_entries, map_flags, pinning and numa_node; decode __type key/value types and nested map/inner-map definitions; validate DATASEC offsets/sizes against the ELF .maps section.
- **Acceptance:** HASH/ARRAY and map-in-map fixtures; explicit unresolved states for unknown fields or truncated type graphs; differential agreement with bpftool BTF dumps. No target execution.

### NQ-034 — Resolve CO-RE relocations against target BTF
- **Status:** pending.
- **Scope:** build a separately pinned target-BTF corpus; resolve local/target types, field access paths, offsets/sizes/existence/signedness, type existence/size/matches and enum values for supported relocation kinds.
- **Acceptance:** independent fixtures and bpftool-based oracle comparisons; explicit unsupported/unresolved results; never claim kernel verifier equivalence.

### NQ-031 — Acquire licensed upstream eBPF binaries
- **Status:** blocked on acquisition and per-file license review. Typed ledger has six candidate records, all unknown-license, from one source family; zero eligible real-world and zero compiled-upstream samples.
- **Actions:** select explicit MIT/BSD/GPL-eligible source files from cilium/ebpf, libbpf-bootstrap, Linux BPF selftests and Aya; pin immutable revisions, per-file SPDX and source hashes; reproducibly compile at least ten distinct EM_BPF objects across three source families; compare Morrow against readelf, llvm-objdump and bpftool BTF dumps. Never load, attach, test-run or execute targets.

## P1 — Other qualification blockers

### NQ-006 — Resolve Assemblage ELF access
- **Status:** blocked; repository Actions secret HF_TOKEN remains blank and the pinned Hugging Face index returned HTTP 404. User action required: add a read-scoped token or authorize another authenticated route.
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

# Morrow — Resumable Next-Action Queue

Update statuses and evidence as work proceeds. Do not mark an item complete from code presence alone.

## Latest checkpoint — 2026-12-16, after PR #84 merge

- **Main:** `2f8f48361ee0d61d19ff22dccb34f01a7ea9f7b4`. PRs #78–#85, #87 and #89 merged; no open PRs at snapshot.
- **PR #84 merged:** static BTF map extraction from DATASEC .maps through VAR to STRUCT; __uint map configuration values; __type key/value types and sizes; __array inner-map candidates; map type names, field offsets and DATASEC/ELF section bounds.
- **PR #84 validation:** initial CI run `49762338690` failed one test because the expected inner-map descriptor omitted the correct BTF-derived struct size (4 bytes). The test expectation was corrected in commit `6e6f882190fd349bae2040ae85d7561d067a826b`. Corrected PR CI `49763344599` is in progress (Python suites running; macOS x86_64/Mach-O queued); post-merge main CI `49763384607` is in progress (Python suites running; macOS ARM64 active, macOS x86_64/Mach-O queued).
- **Ground truth:** corrected PR run `49763344440` passed Linux ELF, macOS Mach-O and Windows PE. Main push run `49763384886` passed Linux/Windows but its macOS job was cancelled by a newer workflow event.
- **iOS:** previous main run `49760593542` passed device/Simulator ARM64, simulator boot, XCFramework, Swift API integration and artifact upload. Corrected PR rerun `49763344722` was in progress at simulator boot; main rerun `49763384705` was cancelled.
- **Prior verified CI:** PR #83 run `49760430834` and main run `49760594313` passed all jobs. Python 3.10/3.11/3.12 each reported 2,043 passed, 19 skipped, 129 subtests. Main also passed Rust/C, native Linux/Windows/macOS x86_64/ARM64 builds, PE/ELF/Mach-O qualification, Windows containment and Release Evidence & Provenance.
- **Typed evidence:** 222 rows, 45 domains, 5/45 qualified (PE, Mach-O, .NET CLR, JVM class, JVM JAR). Evidence classes: 160 upstream binary, 10 compiled-upstream-source, 49 generated fixture, 3 environment sample. eBPF remains unqualified.
- **45×10 scope:** 533 domain-appropriate units. eBPF tracks three raw EM_BPF ELF objects and ten generated fixtures; typed candidates are six unknown-license records from one family, with zero eligible real-world and zero compiled-upstream samples.
- **Live alloy preview:** run `49751035226` passed: 60 acquired rows, 60/60 parser-oracle agreements, 30 CC-BY-4.0 verified and 30 unknown-license, 20 structure-bearing records across three families, 6/45 preview-qualified domains, 282 preview rows. Artifact `16976743894`, SHA-256 `f3d9f4bcb30dd1e0a8c0e77c73f9e8676293f9adf10ec67ce37e56d911d07500`. Preview-only; no manifest mutation.
- **BTF graph/location/maps:** bounded nodes/edges, STRUCT/UNION members/bitfields, INT, ARRAY, ENUM/ENUM64, FUNC/FUNC_PROTO, VAR, DATASEC, canonical TYPEDEF/VOLATILE/CONST/RESTRICT/TYPE_TAG chains, LOC_PARAM/LOC_PROTO/LOCSEC, map fields and inner-map candidates. Budgets: 50k nodes, 50k detailed items per node, 200k edges with explicit truncation.
- **Readiness:** no formal TRL assigned. Fine-tuning remains disabled; no adjudicated vulnerability-positive/verified-negative ground truth exists.

## P0 — Verify PR #84 post-merge

### NQ-035 — Validate BTF map definitions and map-in-map extraction
- **Status:** implementation merged in PR #84. Corrected PR CI and post-merge main CI in progress. Ground-truth corrected PR run passed; main macOS ground-truth rerun cancelled. iOS corrected PR rerun in progress at Simulator boot.
- **Scope:** resolve DATASEC .maps entries through VAR to STRUCT; decode __uint pointer-to-array values (map type, max_entries, flags, pinning, NUMA, map_extra); decode __type key/value types and sizes; decode __array values arrays of pointers to inner map structs; validate DATASEC offsets/sizes against ELF .maps bytes.
- **Acceptance:** HASH and ARRAY_OF_MAPS fixtures, inner-map candidate resolution, bounds mismatch and graph-truncation behavior; corrected PR and post-merge CI pass. Static analysis only—no maps created or loaded.

## P1 — BTF/eBPF implementation closure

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

# Morrow — Resumable Next-Action Queue

Update statuses and evidence as work proceeds. Do not mark an item complete from code presence alone.

## Latest checkpoint — 2026-12-16, after PR #81

- **Main:** `4e341204e5bf4950cc020d5ca910875665be08ec`. PRs #78–#81 merged; no open PRs at snapshot.
- **Merged:** #67–#68 live-preview gate corrections; #69–#70 static eBPF instruction/BTF/CO-RE metadata; #71–#73 synthetic BTF fixture repairs; #74 production NUL termination fix; #75–#77 continuity updates; #78 bounded BTF graph parser; #79 graph regression coverage and correct signed-INT fixture; #80 continuity handoff; #81 state snapshot.
- **Typed evidence:** 222 rows, 45 domains, 5/45 qualified (PE, Mach-O, .NET CLR, JVM class, JVM JAR). Evidence classes: 160 upstream binary, 10 compiled-upstream-source, 49 generated fixture, 3 environment sample. eBPF remains unqualified.
- **45×10 scope:** 533 domain-appropriate units. eBPF tracks three raw EM_BPF ELF objects and ten generated fixtures; typed candidates are six unknown-license records from one family, with zero eligible real-world and zero compiled-upstream samples.
- **Live alloy preview:** run `49751035226` passed: 60 acquired rows, 60/60 parser-oracle agreements, 30 CC-BY-4.0 verified and 30 unknown-license, 20 structure-bearing records across three families, 6/45 preview-qualified domains, 282 preview rows. Artifact `16976743894`, SHA-256 `f3d9f4bcb30dd1e0a8c0e77c73f9e8676293f9adf10ec67ce37e56d911d07500`. Preview-only; no manifest mutation.
- **CI:** PR #79 run `49757606878` passed all required PR jobs. Main push run `49757636249` passed Python 3.10/3.11/3.12 (2,039 passed, 19 skipped, 129 subtests per version), Rust/C, Linux/Windows/macOS x86_64/ARM64 native builds, PE/ELF/Mach-O qualification, Windows worker containment and Release Evidence & Provenance.
- **Ground truth:** run `49757636189` passed Linux ELF, macOS Mach-O and Windows PE.
- **iOS:** previous full device/Simulator ARM64 qualification run `49753452854` passed. Fresh post-PR79 rerun `49757636023` was still in progress at this snapshot.
- **BTF graph:** PR #78/#79 now provide bounded graph nodes and reference edges, STRUCT/UNION members and bitfields, INT and ENUM/ENUM64 details, ARRAY, FUNC/FUNC_PROTO, VAR, DATASEC, qualifiers/tags, dangling-reference rejection, full seven-bit kind and 24-bit vlen decoding, 50k node/detail and 200k edge budgets with explicit truncation.
- **Readiness:** no formal TRL assigned. Fine-tuning remains disabled; no adjudicated vulnerability-positive/verified-negative ground truth exists.

## P0 — Verify remaining post-merge workflow

### NQ-001 — Complete post-PR79 iOS qualification rerun
- **Status:** run `49757636023` was still in progress at the latest check. Previous full qualification `49753452854` passed device and Simulator ARM64, simulator boot, XCFramework, Swift API integration and artifact upload.
- **Acceptance:** fresh run passes device/Simulator builds, boot, XCFramework, Swift API integration and artifact upload. Record final artifact and logs.

## P1 — BTF/eBPF implementation closure

### NQ-030 — Complete BTF type graph semantics
- **Status:** first bounded graph slice merged in PR #78; regression suite merged in PR #79. Full PR and main CI passed.
- **Remaining:** canonical typedef/qualifier chain resolution; BTF map definitions and inner-map relationships; current Linux UAPI location metadata kinds 20–22; differential checks against bpftool BTF dumps. Current graph preserves direct references but does not claim full canonical resolution.

### NQ-032 — Support newer BTF location metadata kinds
- **Status:** pending.
- **Scope:** add BTF_KIND_LOC_PARAM (20), LOC_PROTO (21) and LOCSEC (22) according to Linux UAPI; decode bounded value arrays, location-parameter type references and function/LOC_PROTO/offset records.
- **Acceptance:** fixtures cover all three kinds, valid and dangling references, oversized vlen truncation, endian-aware decoding and bounded resource behavior. No target execution.

### NQ-033 — Resolve typedef/qualifier chains and BTF maps
- **Status:** pending.
- **Scope:** canonicalize TYPEDEF/VOLATILE/CONST/RESTRICT/TYPE_TAG chains with cycle and unresolved-target states; resolve DATASEC .maps entries through VAR to STRUCT definitions; expose map type, key/value type/size, max entries, flags, pinning and inner-map relationships where encoded.
- **Acceptance:** recursive/cyclic/missing-ID fixtures; map-in-map fixtures; agreement with bpftool BTF output; no silent assumptions when map fields are absent or ambiguous.

### NQ-034 — Resolve CO-RE relocations against target BTF
- **Status:** pending.
- **Scope:** build a separately pinned target-BTF corpus; resolve local and target types, field access paths, field offsets/sizes/existence/signedness, type existence/size/matches and enum values for supported relocation kinds.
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

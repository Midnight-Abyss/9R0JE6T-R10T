# Morrow — Persistent Execution Handoff

**Snapshot:** 2026-12-16  
**Repository:** https://github.com/Midnight-Abyss/Morrow  
**Current branch:** main  
**Latest verified main SHA:** `5169f6d67ea1b11f0083b173478c6f3e8b4b5737`  
**Latest merged PR:** #84 — BTF map definitions and map-in-map relationships  
**Open PRs at snapshot:** none  
**Status:** active engineering; not production-ready; no formal TRL assigned.

> Refresh main, PRs and Actions before every new session. This is a dated handoff, not a live status API.

## 1. Mandatory startup

1. Confirm repository identity: `Midnight-Abyss/Morrow`; do not confuse it with the separate Reverse Forge project.
2. Read root `AGENTS.md` and root `CONTINUE_HERE.md`.
3. Read every file in `docs/continuity/`, especially `STATE.json`, `NEXT_ACTIONS.md`, `DECISIONS.md`, `EXECUTION_LOG.md` and `SESSION_START_PROMPT.md`.
4. Refresh main SHA, open PRs, workflow runs, reviews, artifacts and changed files.
5. Recompute evidence counts from `training_data/manifests/scope_evidence_v2.json` and `scope_45x10.json`; never infer qualification from aggregate unit totals.
6. Continue the highest-priority unblocked item. Inspect actual workflow logs/artifacts before marking it complete.
7. At each substantial checkpoint update state, queue, both handoffs and append the execution log.

## 2. Latest verified state

- Main: `5169f6d67ea1b11f0083b173478c6f3e8b4b5737`.
- PRs #67–#85 and #87 are merged. PR #78 added bounded BTF type graph decoding; #79 added graph regression coverage; #83 added BTF location metadata kinds 20–22 and canonical typedef/qualifier resolution; #84 added BTF map definitions and map-in-map candidates.
- PR #83 CI run `49760430834` and post-merge main CI `49760594313` passed all required checks. Python 3.10/3.11/3.12 each reported 2,043 passed, 19 skipped and 129 subtests passed. Main also passed Rust/C, Linux/Windows/macOS native builds, PE/ELF/Mach-O, Windows containment and Release Evidence & Provenance.
- Ground-truth run `49760593755` passed Linux ELF, macOS Mach-O and Windows PE. iOS run `49760593542` passed device/Simulator ARM64, simulator boot, XCFramework, Swift API integration and artifact upload.
- PR #84 map extraction: DATASEC .maps through VAR to STRUCT; __uint map type/max_entries/flags/pinning/NUMA/map_extra; __type key/value types and sizes; __array values arrays of pointers to inner-map structs; map type names, member offsets, variable linkage and section-bound checks.
- **PR #84 validation:** initial CI run `49762338690` had one test failure because the expected inner-map descriptor omitted the correct BTF-derived struct size (4 bytes). The fixture expectation was corrected in commit `6e6f882190fd349bae2040ae85d7561d067a826b`. Corrected PR CI `49763344599` was pending; post-merge main CI `49763384607` queued. Corrected ground-truth `49763344440` in progress; main ground-truth `49763384886` queued. Corrected iOS `49763344722` pending; main iOS `49763384705` pending. Do not claim PR #84 full validation until those runs complete.
- Typed evidence ledger: 222 rows across 45 domains; 5/45 qualified (PE, Mach-O, .NET CLR, JVM class, JVM JAR). Evidence classes: 160 upstream binaries, 10 compiled-upstream-source artifacts, 49 generated fixtures and 3 environment samples.
- 45×10 ledger: 533 domain-appropriate units. This is not 533 upstream binaries.
- Alloy live preview run `49751035226` passed: 60 records, 60/60 parser-oracle agreements, 30 CC-BY-4.0 verified and 30 unknown-license, 20 structure-bearing records, three source families, preview audit 6/45, 282 preview rows. Artifact `16976743894`, SHA-256 `f3d9f4bcb30dd1e0a8c0e77c73f9e8676293f9adf10ec67ce37e56d911d07500`. **Preview-only; no live manifest import.**
- eBPF remains partial and unqualified. Six typed candidate rows have unknown licenses and one source family; zero eligible real-world and zero compiled-upstream samples. The 45×10 matrix tracks three raw EM_BPF objects plus ten generated fixtures.
- Fine-tuning remains disabled. No adjudicated vulnerability-positive/verified-negative ground truth exists. No formal TRL is assigned.

## 3. Priority work

1. **P0 — Verify PR #84 post-merge:** poll corrected PR and main CI, ground-truth and iOS runs; require full Python 3.10/3.11/3.12 regression, native builds, PE/ELF/Mach-O qualification, containment and release evidence.
2. **P1 — CO-RE resolution:** evaluate relocation metadata against a separately pinned target BTF corpus; preserve unresolved states and compatibility reasons.
3. **P1 — Licensed upstream eBPF corpus:** acquire at least ten distinct EM_BPF outputs from at least three independent source families. Per-file SPDX and immutable source revisions are required. Compare Morrow with readelf, llvm-objdump and bpftool. Never load/attach/test-run/execute targets.
4. **P1 — Assemblage ELF:** still blocked by blank repository Actions secret `HF_TOKEN`; pinned `index.jsonl` fetch previously returned HTTP 404. User must add a read-scoped token or authorize another authenticated route. Preserve pinned revision and verify SHA-256 `d85a5d51662908827a828b2267356754d896431904a439469006420372d9f4d6`.
5. **P1 — Alloy structure matching:** implement spglib-backed symmetry normalization and cross-source structural matching; exact-provider hashes are not crystallographic identity.
6. **P2 — Performance:** establish reproducible worker 1/2/4 cold/warm baselines with p50/p95, throughput, RSS, CPU, queue wait, failures and completeness. No benchmark has yet been measured. Do not restart/provision billable EC2 without explicit need and cost review.
7. **P2 — Remaining domains and learning:** acquire licensed provenance-complete samples for underrepresented formats; adjudicate positive/negative vulnerability labels, independent oracles, negative controls and lineage-aware splits before fine-tuning.

## 4. Evidence and safety rules

- Keep upstream binaries, compiled-upstream artifacts, generated fixtures, malformed fixtures, live datasets, formal vectors and environment samples separate.
- Unknown-license samples are excluded from eligible real-world qualification and training.
- Parser agreement validates interpretation, not vulnerability ground truth.
- Three source families are required for domain qualification; they do not prove structural uniqueness.
- Live previews are not imported without separate review.
- Never execute acquired targets or load them as modules. Static parsing and bounded analysis only.
- Never weaken tests to obtain green CI.
- Do not merge, deploy, force-push, delete user data or start billable infrastructure without explicit authorization.
- Do not infer TRL 8 or production readiness from feature counts, corpus size or CI alone.

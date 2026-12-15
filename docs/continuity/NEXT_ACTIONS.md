# Morrow — Resumable Next-Action Queue

Update statuses and evidence as work proceeds. Do not mark an item complete from code presence alone.

## P0 — Reconcile and verify current branch state

### NQ-001 — Refresh PR and branch state
- **Status:** in progress — PRs #50, #51, #53, #54 and #55 are merged. PR #56 is open as a draft on `research/gaia-acquisition-fix-20261216`; its current head is `a9e2833afb302573088734b7c66d56044455ad21` before continuity updates. Refresh exact head and checks.
- **Actions:** fetch PR #56, reviews, review threads, checks and changed files; compare against `main`.
- **Acceptance:** exact base/head SHAs and PR status recorded in `STATE.json` and `EXECUTION_LOG.md`.
- **Do not:** merge PR or assume it remains draft/open without checking.

### NQ-002 — Run current typed evidence audit
- **Status:** completed — run `49660573784` passed schema/audit on the checked-in 202-row manifest: **3/45 qualified** (PE, Mach-O, .NET CLR), 42 pending. The auditor honors per-domain analyzer pins and the minimum-three-source-family policy.
- **Policy:** every domain requires at least three distinct eligible source families; real-world evidence must include `lineage.source_family_id`.
- **Do not:** count generated fixtures, environment samples or unknown-license records toward real-world qualification.

### NQ-003 — Inspect and execute live-domain refresh workflow
- **Status:** in progress — run `49661800712` acquired 40 records but failed acceptance: 30 oracle agreements, 10 Gaia disagreements. All ten disagreements were Gaia source IDs with leading whitespace in the TSV; pandas comparison did not strip them. Artifact `16936529130`, SHA-256 `e6b022f590d73d093c60ddeec2d25f04a314eac93f6a348bfbb524d7a6f9d5bd`.
- **Fix:** PR #56 adds a testable Gaia acquisition helper and normalizes pandas `Source` values with `.str.strip()`; regression test added. Rerun `49662433564` is in progress.
- **Acceptance:** 40 records, 40/40 independent parser agreements, verified source snapshot hashes, correct preview audit (3/45 under source-family policy), and no import into the checked-in manifest.
- **Do not:** treat the 30/40 agreeing batch as accepted or upgrade Gaia/ATNF/PubChem licenses without evidence.

### NQ-004 — Inspect and execute XEX2 static reanalysis
- **Status:** completed — run `49660573886`: 10/10 static parses, no failures, `execution_performed=false`, upstream SHA-1 checks all agree. Analyzer revision `077993eaa57522cdf81532c263cfde940f2e45b6`; artifact `16934934475`.
- **Blocker:** all ten XEX2 samples remain license-unknown and are excluded from eligible real-world qualification.

### NQ-005 — Full CI and independent review
- **Status:** in progress — PR #56 run `49662433548` is pending. Earlier run `49661800698` had wheel/sdist, Linux/Windows native and PE/ELF jobs successful; macOS and Python 3.10/3.11/3.12 security-regression jobs were still running at last observation.
- **Acceptance:** every required job reaches a final conclusion; investigate and fix failures rather than relying on partial success.

## P1 — Repair blocked evidence acquisition

### NQ-006 — Recover Assemblage ELF dataset snapshot
- **Status:** blocked — run `49660573995` received HTTP 404 from `hf_hub_download` for `index.jsonl` at immutable revision `75927b9d8627ec485e5a74022a0d41bfedcc05e7`; `HF_TOKEN` was blank. No ELF sample was analyzed.
- **New evidence:** Hugging Face's file page confirms the 23.5 MB index exists at that exact revision and publishes SHA-256 `d85a5d51662908827a828b2267356754d896431904a439469006420372d9f4d6`. The dataset documentation says anonymous requests have a lower rate limit and recommends `HF_TOKEN`.
- **Actions:** retry with a repository read token stored as the `HF_TOKEN` Actions secret, or test the official direct download URL with authentication; verify SHA-256 before parsing.
- **Do not:** replace the pinned dataset revision with a mutable latest snapshot or accept an unverified index.

### NQ-007 — License and provenance triage for upstream candidates
- **Status:** pending.
- **Actions:** review each upstream license at pinned source commit, binary provenance, redistribution terms and submodule/vendor notices. Source-repository license alone is insufficient if binary provenance is ambiguous.
- **Acceptance:** per-record license basis recorded; unknowns remain excluded.

## P2 — Strengthen evidence quality and data readiness

### NQ-008 — Domain-specific eligibility and lineage
- **Status:** partially implemented — PR #53 enforces three source families and mandatory `source_family_id` for real evidence. Remaining: lineage graph across source repository, upstream revision, package/release, build recipe/toolchain, parent artifacts, forks, repackaging and duplicate builds.
- **Acceptance:** deterministic audit prevents same-family variants, forks and repackaged binaries from inflating coverage.

### NQ-009 — Adjudicated vulnerability labels and oracle suite
- **Status:** blocked.
- **Actions:** define label taxonomy and adjudication protocol; collect legally usable samples; require reproducible findings, independent confirmation and negative controls; preserve uncertainty and disagreement.
- **Do not:** treat parser output or heuristic alerts as vulnerability ground truth.

### NQ-010 — Benchmarks and runtime hardening
- **Status:** pending.
- **Actions:** baseline and worker scaling 1/2/4; cold/warm; representative normal, malformed and worst-case corpus. Measure p50/p95 latency, throughput, RSS, CPU, queue wait, failures and completeness.
- **Acceptance:** artifacts tied to exact commit, host, OS, runtime, corpus hashes and config. Cloud corpus rehash only after safe identity verification.

### NQ-011 — Acquire remaining real-world samples
- **Status:** pending.
- **Actions:** prioritize domains with zero upstream artifacts or fewer than ten eligible samples. Pin immutable sources, review licenses, deduplicate by hash and lineage, then analyze through bounded static pipelines.

## P3 — Parser, provenance and workflow follow-ups

### NQ-012 — Independent ATNF PSRCAT parser oracle
- **Status:** implemented and validated in prior preview — ten ATNF records produced ten agreeing independent line-state/regex comparisons. Fresh live refresh still pending.

### NQ-013 — Zenodo CSV parser normalization
- **Status:** implemented and validated in prior preview — blank-header normalization; ten Zenodo records agreed. Fresh live refresh still pending.

### NQ-014 — Full CI dependency and matrix
- **Status:** zstandard pinned in CI; PR #56 matrix run `49662433548` pending.

### NQ-015 — Persist or import live-data preview
- **Status:** preview-only; checked-in manifest unchanged. Previous 40-record batch was accepted under old 4/45 policy but is superseded by three-family gate; latest batch failed 10 Gaia oracle checks. No import.

### NQ-016 — Per-domain analyzer revision governance
- **Status:** implemented. Scope workflow must honor domain pins, then root manifest pin; it must not globally override with the current workflow SHA.

### NQ-017 — Harden VizieR source acquisition
- **Status:** implemented; parser tests pass. Fetch helper has bounded retries, official mirrors and response validation.

### NQ-018 — Preserve per-domain analyzer pins in scope audit
- **Status:** implemented and validated — PR #54; run `49660573784` reports 3/45 and 42 pending.

### NQ-019 — Enforce independent source-family diversity
- **Status:** implemented and merged in PR #53. All 45 domains require at least three distinct eligible source families; real evidence requires `lineage.source_family_id`.
- **Effect:** ten licensed alloy records from one Zenodo family do not qualify; old 4/45 preview is superseded.

### NQ-020 — Repair analyzer workflow shell continuations
- **Status:** implemented and validated — PR #54. PE/Mach-O/.NET 30/30 with 50 oracle agreements; XEX2 10/10 static parses.

### NQ-021 — Correct VizieR parser test fixture escapes
- **Status:** implemented and merged in PR #55. The parser tests passed before the acquisition-stage failure.

### NQ-022 — Make Gaia acquisition a testable, single-path operation
- **Status:** implemented in PR #56; validation pending. `collect_gaia_records()` uses the existing bounded mirror-aware fetch helper, strict TSV parser, ten-row minimum and source snapshot provenance.
- **Root cause addressed:** duplicate top-level Gaia code referenced undefined `gaia_sources`.

### NQ-023 — Normalize padded Gaia source IDs in independent oracle
- **Status:** implemented in PR #56; rerun `49662433564` in progress.
- **Root cause:** VizieR pads `Source` values with leading spaces; pandas retained them while the acquisition parser stripped them, producing ten false disagreements.
- **Fix:** compare `frame['Source'].astype(str).str.strip()` against the normalized record ID; add a regression test using a padded VizieR TSV row.
- **Acceptance:** 40/40 independent parser agreements, all source hashes verified, preview audit 3/45, no checked-in import.

## Session completion checklist
- [ ] Refresh PR #56 head/base and Actions state.
- [ ] Confirm live refresh rerun and inspect artifact contents.
- [ ] Confirm full CI and ground-truth workflows have final conclusions.
- [ ] Recompute current manifest counts and audit output.
- [ ] No unsupported status claims added.
- [ ] `STATE.json`, queue, execution log and fresh-session handoff updated.

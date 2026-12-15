# Morrow — Resumable Next-Action Queue

Update statuses and evidence as work proceeds. Do not mark an item complete from code presence alone.

## P0 — Reconcile and verify current branch state

### NQ-001 — Refresh PR and branch state
- **Status:** in progress — PRs #50, #51, #53 and #54 are merged. PR #55 is open as a draft on `research/live-tsv-test-fix-20261216`; refresh its head and checks before relying on them.
- **Entry:** fresh session has read `CONTINUE_HERE.md`.
- **Actions:** fetch PR #50, exact head SHA, review threads, reviews, checks, changed files; compare branch to `main`; inspect full diff.
- **Acceptance:** exact base/head SHAs and PR status recorded in `STATE.json` and appended to `EXECUTION_LOG.md`.
- **Do not:** merge PR or assume it is still draft/open without checking.

### NQ-002 — Run current typed evidence audit
- **Status:** completed — run 49660573784 passed schema/audit on the checked-in 202-row manifest: 3/45 qualified (PE, Mach-O, .NET CLR), 42 pending. The auditor honors per-domain analyzer pins and the minimum-three-source-family policy. The old 242-row preview's 4/45 result is superseded because binary_alloys has only one eligible source family.
- **Inputs:** current branch `training_data/manifests/scope_evidence_v2.json`, schema, `scripts/audit_scope_evidence.py`.
- **Actions:** run JSON schema validation and auditor against the exact current manifest; capture stdout, exit code, revision and manifest SHA-256. Reconcile per-domain class counts and eligibility reasons.
- **Acceptance:** fresh report generated from current head; no stale 162-row result presented as current; discrepancies corrected in manifest/report/tests.
- **Do not:** count `generated_fixture` or `environment_sample` toward real-world qualification; do not count unknown-license candidates as training-eligible.

### NQ-003 — Inspect and execute live-domain refresh workflow
- **Status:** blocked pending rerun — prior run 49657601973 acquired 40 records and 40/40 parser agreements, but its 4/45 result is superseded by PR #53's minimum-three-source-family rule. The ten CC-BY-4.0 alloy records all share one Zenodo source family. Main run 49660573780 failed before acquisition because a parser test fixture contained double-escaped tabs/newlines; PR #55 corrects the fixture and live refresh run 49660751807 is in progress. No live rows are imported.
- **Workflow:** `.github/workflows/live-domain-data-refresh.yml`.
- **Actions:** inspect workflow run on current PR head; if no run exists, use workflow dispatch only if supported/authorized and only after reviewing expected network/runner costs. Inspect job logs and artifact contents. Verify source snapshot hashes, record counts, per-record hashes, source revisions, license basis and independent parser agreement.
- **Acceptance:** downloadable workflow artifact and machine-verifiable summary; qualify only records meeting every gate. Add evidence rows only after verification.
- **Do not:** assume workflow presence means run success; do not upgrade Gaia/ATNF/PubChem licensing without evidence.

### NQ-004 — Inspect and execute XEX2 static reanalysis
- **Status:** completed — run 49660573886 parsed 10/10 XEX2 samples, 0 failures, `execution_performed=false`, upstream SHA-1 checks all agree. Analyzer revision `077993eaa57522cdf81532c263cfde940f2e45b6`; artifact 16934934475. All ten remain license-unknown.
- **Workflow:** `.github/workflows/xex-corpus-reanalysis.yml`; script `scripts/reanalyze_xex_corpus.py`.
- **Actions:** inspect test and workflow run. Review the XEX analyzer API and script output contract. Confirm no target execution/decryption/decompression. Verify all ten source hashes/sizes/checksums and capture per-sample output.
- **Acceptance:** 10/10 downloaded and verified, or explicit per-sample failures; no false success; output artifact retained and source-license state unchanged.
- **Do not:** infer ten successful parses from ten manifest rows.

### NQ-005 — Full CI and independent review
- **Status:** in progress — main run 49660573749 had completed package/native/Linux/Windows jobs successfully; remaining macOS/native and Python 3.10/3.11/3.12 security-regression jobs were still running at last check. PR #55 CI run 49660751816 is queued. Refresh before concluding.
- **Actions:** run full CI on exact PR head; inspect all failed/cancelled jobs; review workflow permissions, dependency pins, tests and data-handling. Run focused tests locally or in CI as appropriate. Do not cancel the matrix while branch commits are still being added.
- **Acceptance:** all required checks have final conclusions; unresolved failures are documented and fixed or explicitly blocked.

## P1 — Repair blocked evidence acquisition

### NQ-006 — Recover Assemblage ELF dataset snapshot
- **Status:** blocked — run 49660573995 reached the dataset download stage but `index.jsonl` returned HTTP 404 at immutable revision `75927b9d8627ec485e5a74022a0d41bfedcc05e7`; `HF_TOKEN` was blank. Unit tests pass; no ELF samples were analyzed. Artifact 16937530592.
- **Known issue:** pinned 2026 index URL returned HTTP 404.
- **Actions:** inspect the exact dataset card/revision, available file tree and history; identify immutable snapshot or official API. If authentication is required, use the repository secret `HF_TOKEN` without exposing it. Record original failure and any replacement source.
- **Acceptance:** exact upstream revision, downloaded byte hash, artifact count, Morrow analysis commit and parser/oracle outputs.
- **Do not:** silently substitute a mutable latest snapshot.

### NQ-007 — License and provenance triage for 70 new upstream candidates
- **Status:** pending
- **Actions:** review upstream license at pinned source commit, binary/sample provenance, redistribution restrictions and any submodule/vendor notices. Treat source-repo license as insufficient if binary provenance is ambiguous.
- **Acceptance:** per-record `license.status` and cited basis updated; unknowns remain excluded. Keep legal/policy uncertainty explicit.

## P2 — Strengthen evidence quality and data readiness

### NQ-008 — Domain-specific eligibility and lineage
- **Status:** partially implemented — PR #53 added `minimum_distinct_source_families=3` to all 45 policies, requires `lineage.source_family_id` for real-world evidence, and adds regression tests. Remaining work: strengthen source/build/package lineage grouping and detect forks, repackaging, duplicate builds and same-family leakage.
- **Acceptance:** deterministic audit prevents fixtures, repeated builds or same-family variants from satisfying independent real-world diversity thresholds.

### NQ-009 — Adjudicated vulnerability labels and oracle suite
- **Status:** blocked
- **Actions:** define label taxonomy and adjudication protocol; collect only legally usable samples; require reproducible findings, independent confirmation and negative-control samples; preserve uncertainty and disagreement.
- **Acceptance:** documented inter-rater/adjudication record, provenance, vulnerability evidence, false-positive/false-negative accounting and dataset leakage checks.
- **Do not:** fine-tune on parser outputs or heuristic alerts as if they were vulnerability ground truth.

### NQ-010 — Benchmarks and runtime hardening
- **Status:** pending
- **Actions:** run reproducible baseline and worker scaling 1/2/4; cold/warm; representative normal, malformed and worst-case corpus. Measure p50/p95 latency, throughput, RSS, CPU, queue wait, failures and analysis completeness. Verify correctness/oracle coverage does not regress.
- **Acceptance:** benchmark artifacts tied to exact commit, host, OS, runtime, corpus hashes and config. Cloud corpus rehash only after approved safe access and identity confirmation.
- **Do not:** restart the historical EC2 instance without cost review and explicit need.

## P3 — Expand coverage after reconciliation

### NQ-011 — Acquire remaining real-world samples
- **Status:** pending
- **Actions:** prioritize domains with zero upstream artifacts or fewer than ten independent eligible artifacts. Pin immutable sources, review licenses before download/redistribution, deduplicate by SHA-256 and lineage, and analyze using bounded static pipelines.
- **Acceptance:** no domain count advances until its domain-specific evidence policy and analysis/oracle gates pass.

## Session completion checklist

- [ ] PR head/base and CI state refreshed.
- [ ] Current manifest counts recomputed.
- [ ] No unsupported status claims added.
- [ ] All meaningful changes have focused tests.
- [ ] Exact validation output and commit recorded.
- [ ] `STATE.json` updated.
- [ ] Queue statuses updated.
- [ ] Execution log appended.
- [ ] Fresh-session handoff remains accurate.

## Additional follow-up tasks

### NQ-012 — Add independent ATNF PSRCAT parser oracle
- **Status:** implemented and validated — independent line-state/regex parser added; ten ATNF records produced ten agreeing oracle comparisons in live refresh run 49657601973.
- **Actions:** inspect the ATNF PSRCAT text/database format and the existing acquisition parser. Implement a genuinely independent parser path (not a wrapper around the same parser) and compare normalized record IDs/selected fields for the ten acquired records. Keep source-license status unknown until terms are reviewed.
- **Acceptance:** ten deterministic record comparisons with explicit agree/disagree/inconclusive states and regression fixtures.

### NQ-013 — Verify live Zenodo CSV parser correction
- **Status:** implemented and validated — blank-header normalization passed; ten Zenodo records agree in live refresh run 49657601973.
- **Branch:** `research/continuity-20261216`
- **Changes:** normalize pandas `Unnamed: N` labels to empty header names before comparing with stdlib `csv.DictReader`; add a regression test for a blank first header; correct the test fixture to contain actual newline-delimited rows.
- **Acceptance:** focused unit test and live refresh workflow pass; all ten Zenodo row comparisons agree against the same pinned source snapshot; artifact confirms snapshot hash unchanged.
- **Do not:** import the previous ten disagreeing rows as qualified evidence.

### NQ-014 — Re-run full CI with zstandard
- **Status:** in progress — main run 49660573749 and PR #55 run 49660751816 must reach final conclusions; zstandard is included in CI test dependencies.
- **Change:** `.github/workflows/ci.yml` installs `zstandard>=0.23.0` for the Python regression matrix.
- **Acceptance:** all Python 3.10/3.11/3.12 full regression jobs pass collection and execution; investigate any new failures.

### NQ-015 — Persist or explicitly retain the validated live-data preview
- **Status:** preview validated; checked-in manifest intentionally unchanged
- **Evidence:** run `49657601973`, artifact `16933709590`; 40 records, 40 oracle agreements, 10 license-verified and 30 unknown; 242-row preview, 4/45 qualified.
- **Actions:** retain the preview artifact and its source snapshots. Before importing into the checked-in manifest, decide whether one Zenodo source family is sufficient for the current `binary_alloys` qualification policy or require independent source-family diversity.
- **Acceptance:** any eventual import is a reviewed commit with the exact artifact/manifest digest and a fresh checked-in-manifest audit.
- **Do not:** treat 30 unknown-license records as training-eligible or silently claim cross-source coverage from the ten alloy rows.

### NQ-016 — Per-domain analyzer revision governance
- **Status:** implemented; schema/auditor validation passed
- **Change:** optional `domains[].analysis_revision` override; root revision remains the default. Four live-data domains pin to `03e1a84fd83b4c5b68ab4e16c464927163f4cb10`; binary analysis retains root pin `85e9a48e83dedf60c448eb2cf2f036573060813e`.
- **Acceptance:** every evidence run must match its domain's resolved pin; metadata-only manifest changes must not invalidate unrelated domains.

### NQ-017 — Harden VizieR source acquisition
- **Status:** implemented; PR #55 fixes a remaining test-fixture escaping defect; live refresh rerun is in progress.
- **Change:** reject HTTP-200 error VOTables and empty VizieR tables; retry with bounded backoff and official CDS/NAO mirrors; write valid newline-terminated partial JSON.
- **Evidence:** fetch-helper tests passed in live workflow run `49657601973`; that successful acquisition used the primary VizieR URL.
- **Acceptance:** retain the error-body and empty-table fallback tests; do not count empty/metadata-only responses as acquired data.


### NQ-018 — Preserve per-domain analyzer pins in scope audit
- **Status:** implemented and validated — PR #54 removed the global workflow SHA override; run 49660573784 reports 3/45 and 42 pending.
- **Rule:** the workflow must not pass `--morrow-commit "$GITHUB_SHA"` when the manifest contains domain-specific analyzer revisions.
- **Acceptance:** each domain's expected revision resolves from an intentional CLI override, otherwise its domain pin, otherwise the root manifest pin.

### NQ-019 — Enforce independent source-family diversity
- **Status:** implemented and merged in PR #53.
- **Rule:** all 45 domains require at least three distinct eligible source families; every real-world evidence record must carry `lineage.source_family_id`.
- **Effect:** the earlier 4/45 live preview is superseded; the ten licensed alloy rows share one Zenodo source family and remain pending.
- **Remaining:** acquire two more independent alloy source families and add duplicate/fork/repackaging lineage tests.

### NQ-020 — Repair analysis workflow shell continuations
- **Status:** implemented and validated — PR #54 fixed the extra backslash in three workflow commands. XEX2 run 49660573886 passed 10/10; PE/Mach-O/.NET run 49660573790 passed 30/30 with 50 oracle agreements.
- **Remaining:** review artifacts and update affected per-domain analyzer pins only after the evidence is inspected.

### NQ-021 — Correct VizieR test fixture escapes
- **Status:** in progress — PR #55 changes the empty-table and no-data fixtures to contain actual tabs/newlines. Live workflow run 49660751807 is in progress.
- **Acceptance:** focused parser tests pass; live refresh acquires 40 records; snapshot hashes and 40/40 parser agreements verify; preview audit reports 3/45 under the three-family rule.

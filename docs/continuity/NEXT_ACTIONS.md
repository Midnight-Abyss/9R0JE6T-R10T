# Morrow — Resumable Next-Action Queue

Update statuses and evidence as work proceeds. Do not mark an item complete from code presence alone.

## P0 — Reconcile and verify current branch state

### NQ-001 — Refresh PR and branch state
- **Status:** completed — PR #50 merged at b191497b6732b98d03cb5212b889c424f4cbaddb; follow-up draft PR #51 opened from research/continuity-20261216 at head 1934ea8af9e555e9e14cfa70feb49bdb12c9e5fa; initial checks pending
- **Entry:** fresh session has read `CONTINUE_HERE.md`.
- **Actions:** fetch PR #50, exact head SHA, review threads, reviews, checks, changed files; compare branch to `main`; inspect full diff.
- **Acceptance:** exact base/head SHAs and PR status recorded in `STATE.json` and appended to `EXECUTION_LOG.md`.
- **Do not:** merge PR or assume it is still draft/open without checking.

### NQ-002 — Run current typed evidence audit
- **Status:** completed — run 49652594204 passed schema and audit at 202 rows; 3/45 qualified, 42 pending
- **Inputs:** current branch `training_data/manifests/scope_evidence_v2.json`, schema, `scripts/audit_scope_evidence.py`.
- **Actions:** run JSON schema validation and auditor against the exact current manifest; capture stdout, exit code, revision and manifest SHA-256. Reconcile per-domain class counts and eligibility reasons.
- **Acceptance:** fresh report generated from current head; no stale 162-row result presented as current; discrepancies corrected in manifest/report/tests.
- **Do not:** count `generated_fixture` or `environment_sample` toward real-world qualification; do not count unknown-license candidates as training-eligible.

### NQ-003 — Inspect and execute live-domain refresh workflow
- **Status:** in progress — run 49652593768 acquired and validated 40 source records, but 10 Zenodo parser comparisons disagreed due blank-header normalization and 10 ATNF records lack an independent parser oracle. Header normalization and regression test are in the follow-up branch; fresh workflow run pending.
- **Workflow:** `.github/workflows/live-domain-data-refresh.yml`.
- **Actions:** inspect workflow run on current PR head; if no run exists, use workflow dispatch only if supported/authorized and only after reviewing expected network/runner costs. Inspect job logs and artifact contents. Verify source snapshot hashes, record counts, per-record hashes, source revisions, license basis and independent parser agreement.
- **Acceptance:** downloadable workflow artifact and machine-verifiable summary; qualify only records meeting every gate. Add evidence rows only after verification.
- **Do not:** assume workflow presence means run success; do not upgrade Gaia/ATNF/PubChem licensing without evidence.

### NQ-004 — Inspect and execute XEX2 static reanalysis
- **Status:** completed — run 49652593746: 10/10 static parses, 0 failures, all execution_performed=false, upstream SHA-1 checks agree, pinned analysis revision 85e9a48e83dedf60c448eb2cf2f036573060813e. All ten remain license-unknown.
- **Workflow:** `.github/workflows/xex-corpus-reanalysis.yml`; script `scripts/reanalyze_xex_corpus.py`.
- **Actions:** inspect test and workflow run. Review the XEX analyzer API and script output contract. Confirm no target execution/decryption/decompression. Verify all ten source hashes/sizes/checksums and capture per-sample output.
- **Acceptance:** 10/10 downloaded and verified, or explicit per-sample failures; no false success; output artifact retained and source-license state unchanged.
- **Do not:** infer ten successful parses from ten manifest rows.

### NQ-005 — Full CI and independent review
- **Status:** in progress — run 49652593821 passed native, package, host-binary and Windows containment jobs, but Python 3.10/3.11/3.12 full regression failed collection because zstandard was missing. Follow-up branch adds zstandard>=0.23.0; full rerun pending.
- **Actions:** run full CI on exact PR head; inspect all failed/cancelled jobs; review workflow permissions, dependency pins, tests and data-handling. Run focused tests locally or in CI as appropriate. Do not cancel the matrix while branch commits are still being added.
- **Acceptance:** all required checks have final conclusions; unresolved failures are documented and fixed or explicitly blocked.

## P1 — Repair blocked evidence acquisition

### NQ-006 — Recover Assemblage ELF dataset snapshot
- **Status:** blocked — run 49652593730 returned HTTP 404 for index.jsonl at pinned revision 75927b9d8627ec485e5a74022a0d41bfedcc05e7; HF_TOKEN was blank. Verify authentication or find an immutable alternative.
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
- **Status:** pending
- **Actions:** ensure every domain policy has independent evidence-class minima; construct lineage groups from source repository, upstream revision, binary family, release/package, build recipe/toolchain and parent artifacts. Add tests for duplicate/repackaged/fork-derived leakage.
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
- **Status:** pending
- **Actions:** inspect the ATNF PSRCAT text/database format and the existing acquisition parser. Implement a genuinely independent parser path (not a wrapper around the same parser) and compare normalized record IDs/selected fields for the ten acquired records. Keep source-license status unknown until terms are reviewed.
- **Acceptance:** ten deterministic record comparisons with explicit agree/disagree/inconclusive states and regression fixtures.

### NQ-013 — Verify live Zenodo CSV parser correction
- **Status:** in progress
- **Branch:** `research/continuity-20261216`
- **Changes:** normalize pandas `Unnamed: N` labels to empty header names before comparing with stdlib `csv.DictReader`; add a regression test for a blank first header; correct the test fixture to contain actual newline-delimited rows.
- **Acceptance:** focused unit test and live refresh workflow pass; all ten Zenodo row comparisons agree against the same pinned source snapshot; artifact confirms snapshot hash unchanged.
- **Do not:** import the previous ten disagreeing rows as qualified evidence.

### NQ-014 — Re-run full CI with zstandard
- **Status:** pending
- **Change:** `.github/workflows/ci.yml` installs `zstandard>=0.23.0` for the Python regression matrix.
- **Acceptance:** all Python 3.10/3.11/3.12 full regression jobs pass collection and execution; investigate any new failures.

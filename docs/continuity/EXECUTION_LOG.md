## 2026-12-16 — CI defect and provenance correction

- **PR head before this log update:** `fa6dacd0b9d09c827da710f44ec2f523642afea0`; PR #50 remains open/draft; 43 commits ahead, 0 behind `main`; 22 changed files.
- **Review state:** zero submitted reviews and zero review threads at last check.
- **Schema CI:** run `49650535001` failed on ten generated fixture records (seven kernel-module fixtures and three core-dump fixtures) because `collected_at` and `analysis_runs[].completed_at` were missing. Source generator commits supplied exact creation timestamps; both fields were added in manifest commit `197baa47505cffccabc4f624e4a53cf38abaac74`. A fresh schema validation is still required.
- **XEX2 run:** run `49650535024` completed successfully; 10 requested, 10 completed, 0 failed; artifact `16930684163` SHA-256 `054fbfe0bd434ab7ca8399b039b35e64a55d6252b01e45b370adbf7206b6dcc4`. Artifact inspection showed every sample parsed as Xbox 360 XEX2 and `execution_performed=false`. However, summary incorrectly attributed analysis to manifest revision `e6a7ed187b13ec8b007bf713b6db50d06f40cd48`; actual workflow checkout was merge commit `d639aeeff648ffd0927ec7f9d17cba1e43868ce4`. **Do not count that artifact as current-revision analysis.** Fixed `scripts/reanalyze_xex_corpus.py` to resolve the actual checked-out SHA and added a regression test. Re-run required.
- **Live-data workflow:** run `49650911390` failed at workflow level and returned no jobs through the available API. Inspection found job-level `${{ runner.temp }}` context in environment configuration; removed it and use `$RUNNER_TEMP` within steps in commit `fa6dacd0b9d09c827da710f44ec2f523642afea0`. This is a plausible cause, not yet verified as the actual root cause; inspect the next run.
- **Live-data script:** found `pandas_csv_payload()` used `pd` without importing pandas in that function's scope. Added the import. Also removed a stale hard-coded analysis revision; live qualification now resolves the checked-out SHA. Added a provenance regression test.
- **Continuity:** refreshed PR #50 state and current head, compare count, reviews and task statuses; updated `STATE.json`, `NEXT_ACTIONS.md` and `DECISIONS.md`.
- **Still not run/verified:** fresh 202-row scope audit, successful live-data acquisition/qualification, rerun XEX with correct revision, full CI completion, cloud corpus rehash and execution benchmarks.
- **Next:** inspect Actions on current head; confirm schema check now passes; run live-data and XEX pipelines; inspect artifacts and commit/revision fields; continue with Assemblage ELF blocker.

# Morrow — Append-Only Execution Log

Append new entries at the top. Do not rewrite prior checkpoints except to correct a demonstrable factual error; record corrections explicitly.

## 2026-12-16 — Continuity system established

- **Repository:** `Midnight-Abyss/Morrow`
- **Branch:** `research/live-corpus-20261216`
- **PR:** #50, open draft, targets `main`.
- **Branch comparison:** 29 commits ahead, 0 behind `main` at the comparison captured in this session. Refresh before relying on this.
- **Manifest:** directly fetched `training_data/manifests/scope_evidence_v2.json`; 45 domains, 202 rows: 140 upstream binary, 10 compiled-upstream-source, 49 generated fixture, 3 environment sample.
- **Qualification:** last successful audit reported 3/45 at 162 rows. No fresh audit of 202 rows was run in this checkpoint.
- **Workflows:** live-domain and XEX2 workflow files and scripts exist on the branch. No successful run/artifact was independently verified during this continuity update. Assemblage ELF had a prior HTTP 404 blocker.
- **Cloud:** prior checkpoint recorded instance `i-022093c0306a1e251` in `stopping`; not confirmed stopped. No cloud actions performed in this session.
- **Changes in this checkpoint:** created root `CONTINUE_HERE.md`, `docs/continuity/CONTINUE_HERE.md`, `STATE.json`, `NEXT_ACTIONS.md`, `DECISIONS.md` and this log. These are being committed to the active research branch.
- **Verification:** GitHub file reads and branch-vs-main comparison completed. No local test suite, workflow, live-data acquisition, corpus rehash or benchmark was run as part of this handoff update.
- **Next:** refresh PR #50 and Actions; run current 202-row schema/audit; inspect live-domain and XEX2 workflow results; update this log with exact run IDs and outputs.

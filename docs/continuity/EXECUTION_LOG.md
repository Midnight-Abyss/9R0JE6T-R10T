## 2026-12-16 — Source-family policy and analysis workflow recovery

- **Current branch/PR:** `research/live-tsv-test-fix-20261216`, draft PR #55, head at creation `b97068d3f2daaad20c2fcdbbbabc8193be835210`, base `main`. Refresh the PR head and checks before relying on this checkpoint.
- **Merged PRs:** PR #53 merged at `c850da79059ef63aad63ddd7c9aa078a7bce1ee4` (three-source-family gate); PR #54 merged at `077993eaa57522cdf81532c263cfde940f2e45b6` (per-domain audit pin preservation and analysis workflow shell continuations).
- **Source-family policy:** every domain now requires at least three distinct eligible source families. Real-world evidence requires `lineage.source_family_id`. The auditor and JSON Schema enforce the rule; focused tests passed in scope-audit run `49659781061`. The checked-in-manifest audit run `49660573784` now reports **3/45 qualified**, 42 pending, with PE, Mach-O and .NET CLR ready. It honors each domain's analyzer revision pin.
- **Live preview qualification correction:** the previous 242-row preview result of 4/45 is superseded. Its ten CC-BY-4.0 alloy rows all share one Zenodo source family, below the new minimum of three. No live rows have been imported into the checked-in manifest.
- **Analyzer workflow shell fix:** PR #54 removed a doubled trailing backslash from the `--analysis-commit` arguments in the PE/Mach-O/.NET, XEX2 and Assemblage ELF workflows. This previously made argparse report that required `--output` was missing.
- **PE/Mach-O/.NET:** run `49660573790` succeeded, 30 requested / 30 completed / 0 failed, 50 independent oracle agreements, analysis revision `077993eaa57522cdf81532c263cfde940f2e45b6`; artifact `16936992550`, SHA-256 `3595288f2be9873303999ce5bb9743e54315a3b94347e211fed9724c8f94f14e`.
- **XEX2:** run `49660573886` succeeded, 10/10 static parses, all `execution_performed=false`, upstream SHA-1 checks all agree, analysis revision `077993eaa57522cdf81532c263cfde940f2e45b6`; artifact `16934934475`, SHA-256 `8a57e8b25edf6626f44b3e3a8deab2e7dd12a68197ebcabfb8137d4a4de57295`. Licensing remains unknown; these samples do not qualify the real-world floor.
- **Assemblage ELF:** run `49660573995` reached the download stage but Hugging Face returned HTTP 404 for `index.jsonl` at immutable revision `75927b9d8627ec485e5a74022a0d41bfedcc05e7`; `HF_TOKEN` was blank. No ELF sample was analyzed. Artifact `16937530592`, SHA-256 `b96753fe40295f10a7f119edb8a3c6ff3a63d6c85d74ed69dd0513e83e3e4cc7`.
- **Live refresh:** main run `49660573780` failed in the focused parser tests before acquisition. The source parser delimiter is correct; the remaining no-data test fixture encoded literal backslash-t/backslash-n sequences. PR #55 changes those fixtures to actual tab/newline escapes. Its live workflow run `49660751807` is in progress; do not claim a new acquisition until the run completes and the artifact is inspected.
- **Full CI:** main run `49660573749` had package, Rust/C, Linux and Windows jobs successful, with macOS and Python 3.10/3.11/3.12 security-regression jobs still running at last observation. PR #55 CI run `49660751816` is queued.
- **Ground truth:** main run `49660573916` and PR #55 run `49660751841` were queued at last observation.
- **Continuity:** PR #55 updates `STATE.json`, `NEXT_ACTIONS.md`, this log, `CONTINUE_HERE.md` and the decision register to preserve the current handoff.
- **Still not done:** no live rows imported; no license upgrades for Gaia/ATNF/PubChem; no additional alloy source families; no Assemblage ELF analysis; no vulnerability label adjudication; no benchmark or cloud corpus rehash; no cloud restart.
- **Next:** finish PR #55 live parser workflow and full CI; inspect new artifacts; then resolve the Hugging Face index source blocker and diversify the alloy dataset with independent source families.

## 2026-12-16 — Live-domain preview qualified; 4/45

- **Active PR:** #51, draft, branch `research/continuity-20261216`. Refresh exact head and checks before relying on this snapshot.
- **Checked-in manifest:** 202 evidence rows; root analyzer revision `85e9a48e83dedf60c448eb2cf2f036573060813e`. Four live domains have per-domain revision `03e1a84fd83b4c5b68ab4e16c464927163f4cb10`.
- **Checked-in audit:** run `49657601880` passed schema and auditor on the 202-row manifest; 3/45 qualified (PE, Mach-O, .NET CLR).
- **Live refresh:** run `49657601973`, artifact `16933709590`, digest `4e91295d6f14a56d5fee81daad78cb71d84c499f9dc8f2605d9e41d9d390c263`. Acquired 40 records (10 each Gaia DR3 SB1, ATNF PSRCAT, Zenodo alloy, PubChem). All 40 independent parser comparisons agreed. Snapshot hashes/byte counts and all 40 canonical record hashes were verified.
- **Live merge preview:** idempotent merger verified source URL, snapshot, payload hash, collection timestamp, license basis, analysis revision and unreviewed label state. It added 40 rows to a 242-row preview. Preview audit reported 4/45 qualified (PE, Mach-O, .NET CLR, binary_alloys); 41 pending. Ten alloy rows are license-verified under CC-BY-4.0; the other 30 remain license-unknown.
- **Important qualification limitation:** the ten licensed alloy records originate from one Zenodo source family. The current domain policy permits qualification on ten distinct rows; cross-source diversity remains a separate robustness gap. The 242-row preview has not been imported into the checked-in 202-row manifest.
- **Workflow hardening:** bounded HTTPS retries, rejection of HTTP-200 VizieR error VOTables/empty tables, CDS/NAO mirror fallback, valid partial JSON checkpoint, and per-domain analyzer revision overrides are implemented. Focused live tests passed in run `49657601973`.
- **Final gate:** a stricter acceptance-gate step was added after run `49657601973`; rerun the live workflow to validate that exact final workflow revision. It remains preview-only and has read-only repository permissions.
- **Real-world corpus:** run `49657602067`, artifact `16935091442`, 30/30 completed with 50 independent oracle agreements at root revision `85e9...`.
- **XEX2:** run `49657602188`, artifact `16933814412`, 10/10 static parses, no target execution, upstream SHA-1 checks all agree; licenses remain unknown.
- **Assemblage ELF:** run `49657601907` failed HTTP 404 retrieving the pinned Hugging Face index; `HF_TOKEN` was blank.
- **Full CI:** run `49657601888` was cancelled while branch commits were still being added. `zstandard>=0.23.0` is installed by CI now; a final full matrix run is pending.
- **Fine-tuning:** remains blocked; no vulnerability labels or training-eligible live records were created.
- **Cloud:** no cloud instance restart, new provisioning, corpus rehash or benchmark was performed.
- **Next:** rerun the final live acceptance gate, then full CI with no further code changes; continue ELF source access and source-family/license review.

## 2026-12-16 — Follow-up PR #51 opened

- **PR:** [#51 — Follow-up: stabilize live-data oracle and execution continuity](https://github.com/Midnight-Abyss/Morrow/pull/51), open draft, base `main`.
- **Branch:** `research/continuity-20261216`; head at PR creation `1934ea8af9e555e9e14cfa70feb49bdb12c9e5fa`; 18 commits ahead, 0 behind; 14 changed files.
- **Scope:** blank CSV header normalization, regression test, CI zstandard dependency, updated readiness and persistent continuity records.
- **Mergeability:** GitHub reports mergeable at PR creation. No workflow runs were visible immediately after opening; refresh Actions state.
- **Do not merge:** focused live-data test, live refresh, full CI and Assemblage blocker remain unresolved.
- **Next:** inspect PR #51 Actions, fix any remaining failures, update the execution log and state, and keep PR draft until acceptance criteria are met.

## 2026-12-16 — PR #50 merged; follow-up branch and continuity refresh

- **Repository:** `Midnight-Abyss/Morrow`.
- **PR #50:** merged at `b191497b6732b98d03cb5212b889c424f4cbaddb` on 2026-12-15T21:32:28Z. The former `research/live-corpus-20261216` branch is no longer the active continuation point.
- **Follow-up branch:** `research/continuity-20261216`, created from merged `main`. It currently contains live CSV parser correction, regression test, workflow branch trigger, zstandard CI dependency, and updated readiness/continuity records. Follow-up PR not yet opened.
- **Main typed ledger:** 202 rows / 45 domains; evidence classes 140 upstream binary, 10 compiled-upstream-source, 49 generated fixture, 3 environment sample; manifest analyzer revision `85e9a48e83dedf60c448eb2cf2f036573060813e`.
- **Scope audit:** run `49652594204` passed schema and qualification; 3/45 domains qualified (PE, Mach-O, .NET CLR), 42 pending.
- **PE/Mach-O/.NET:** run `49652593742`, artifact `16933990293`, 30/30 analyzed, 50 independent oracle agreements, analyzer revision `85e9a48e83dedf60c448eb2cf2f036573060813e`.
- **XEX2:** run `49652593746`, artifact `16932711573`, 10/10 static parses, zero failures, execution false, upstream SHA-1 checks all agree. Ten samples remain license-unknown and excluded.
- **Live datasets:** run `49652593768`, artifact `16931114838`, acquired 40 records across Gaia DR3, ATNF PSRCAT, Zenodo alloy and PubChem; all source snapshot hashes/record counts validated. Qualification output: 20 oracle agreements, 10 Zenodo CSV disagreements, 10 ATNF records with no independent parser oracle. The Zenodo disagreements were caused by a parser-label mismatch: stdlib CSV retained an empty first header, pandas renamed it `Unnamed: 0`. Local comparison of all ten Zenodo rows after header normalization returned 10/10 matches.
- **Follow-up live parser fix:** branch commits `2bd9782a91f75df2f611a5f374e71ade35b3251c` (header normalization), `110dc4ee340b92946815a170a74a7adc1c56baf6` (regression test), `80bac4ab1757d0b23a9122f4d4569fca5460c7b6` (workflow branch trigger), `923c40e03e52423523e643897d77d0b17e460ea7` (fix test fixture newlines). First focused workflow run `49653230831` failed because the fixture encoded literal backslash-n characters, not because the parser fix failed. Corrected fixture commit is present; fresh run still pending. Do not import old disagreement output.
- **Assemblage ELF:** run `49652593730` failed with HTTP 404 retrieving `index.jsonl` at pinned revision `75927b9d8627ec485e5a74022a0d41bfedcc05e7`; expected index SHA-256 `d85a5d51662908827a828b2267356754d896431904a439469006420372d9f4d6`. `HF_TOKEN` was blank. No ELF reanalysis is counted.
- **Full CI:** run `49652593821` passed native Rust/C, package, host-binary and Windows containment jobs; Python 3.10/3.11/3.12 full regression failed test collection because `zstandard` was missing. Commit `baefa785628fcb0b4a7b7f3ce7d5923b17d8f5f1` adds `zstandard>=0.23.0` to CI test dependencies. Rerun pending.
- **Continuity:** refreshed `CONTINUE_HERE.md`, `STATE.json`, `NEXT_ACTIONS.md`, `DECISIONS.md`, readiness reports and added `SESSION_START_PROMPT.md`. PR #50 received a post-merge comment with the corrected evidence checkpoint.
- **Cloud:** no cloud action. Historical EC2 state remains last observed `stopping`, not confirmed stopped; no corpus rehash or benchmark.
- **Next:** verify the corrected live-data test/workflow; open a follow-up PR after reviewing the branch diff; rerun full CI; resolve the Assemblage HF access blocker; implement an independent ATNF parser oracle. Keep fine-tuning blocked.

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

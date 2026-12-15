# Morrow — Persistent Execution Handoff

**Snapshot date:** 2026-12-16  
**Repository:** `https://github.com/Midnight-Abyss/Morrow`  
**Active follow-up branch:** `research/live-refresh-continuity-2-20261216`  
**Latest merged research PR:** [#56 — Fix Gaia live-data acquisition orchestration](https://github.com/Midnight-Abyss/Morrow/pull/56)  
**PR #56 merge commit:** `ba626d78c5276038023fe6157387d115dd453931`  
**Current follow-up PR:** none at this snapshot; continuity/report updates are on `research/live-refresh-continuity-2-20261216`.  
**Base branch:** `main`  
**Status:** ongoing research / implementation; not release-ready; no formal TRL assigned.

> Mandatory fresh-session sequence: read root `CONTINUE_HERE.md`, `AGENTS.md`, this document, `STATE.json`, `NEXT_ACTIONS.md`, `DECISIONS.md`, `EXECUTION_LOG.md`, and `SESSION_START_PROMPT.md`. Refresh GitHub state before relying on any SHA, PR, workflow result or artifact count.

## 1. Startup protocol for a fresh session

1. Confirm repository identity: `Midnight-Abyss/Morrow`. Do not assume a local path or reuse a checkout from another project.
2. Read root `AGENTS.md` and all files in `docs/continuity/`.
3. Refresh `main`, the active branch `research/live-tsv-test-fix-20261216`, and PR #55. PRs #50, #51, #53 and #54 are merged; do not assume their former branches still exist. Inspect PR #55 head/base SHA, reviews, checks and changed files.
4. Compare the active branch with `main`; inspect the diff and status. Recalculate ahead/behind counts.
5. Read `training_data/manifests/scope_evidence_v2.json`; recompute counts by `evidence_class` and read the manifest-pinned `analysis_revision`.
6. Inspect latest Actions runs for the exact branch/PR head. A workflow file existing is not proof it ran; a run starting is not proof it passed. Inspect job logs and artifacts.
7. Continue the highest-priority unblocked task in `NEXT_ACTIONS.md`. Avoid repeating completed work.
8. At each checkpoint, update `STATE.json`, `NEXT_ACTIONS.md` if statuses change, and append a dated entry to `EXECUTION_LOG.md`.

## 2. Identity and scope boundaries

- Product: Morrow, a local-first, offline-capable, evidence-driven reverse-engineering and binary-security research platform.
- Repository: `Midnight-Abyss/Morrow`.
- Active workstream: typed evidence ledger, 45-domain corpus qualification, live-domain acquisition, XEX2 static reanalysis, Assemblage ELF reanalysis, full CI and reproducible verification.
- The user's broader mission is to discover security defects missed by ordinary analysis/audits—not to reproduce commercial products.
- **Do not confuse Morrow with Reverse Forge.** Historical AWS path `/home/reforge/9R0JE6T-R10T` was not proven to be Morrow and must not be edited without repository identity verification.
- Do not modify other forked/private projects or the separately excluded Morrow-related projects. Keep changes within this repository and its approved scope.
- User has limited funds. Prefer GitHub-hosted CI and existing resources. No cloud VM restart/provisioning or paid service unless specifically approved.

## 3. Evidence and readiness snapshot

The last directly fetched checked-in v2 manifest contained 45 domain records and 202 evidence rows:
- 140 `upstream_binary`
- 10 `compiled_upstream_source`
- 49 `generated_fixture`
- 3 `environment_sample`

These are ledger rows, not all qualified, rehashed, license-cleared or analyzed at the same revision. The 70 added upstream candidates remain license-unknown and excluded from eligible real-world counts. Generated fixtures support parser regression only and cannot satisfy real-world acquisition gates.

The latest verified checked-in-manifest audit was run `49660573784`: schema validation passed and the 202-row ledger reported **3/45 qualified domains** (PE, Mach-O and .NET CLR), 42 pending. PR #53 added a minimum of three independent source families to all 45 policies and requires `lineage.source_family_id` for real-world evidence. PR #54 removed a global workflow SHA override so the auditor correctly honors per-domain analyzer pins.

At that pinned revision:
- 30 PE/Mach-O/.NET artifacts were re-downloaded, hash/size verified and re-analyzed; 50 independent oracle agreements.
- 10 XEX2 artifacts were statically parsed; upstream SHA-1 checks agreed and `execution_performed=false`. They remain license-unknown and excluded from qualification.
- No live dataset rows have yet been imported into the typed v2 ledger.

The prior live refresh run `49657601973` acquired 40 records and produced 40/40 independent parser agreements. Its 242-row preview's **4/45** result is superseded by the three-source-family policy: ten licensed alloy rows from one Zenodo family do not qualify. The next live refresh run on main (`49660573780`) failed in a regression-test fixture before acquisition. PR #55 fixes the fixture and its rerun (`49660751807`) is in progress. No live rows have been imported into the checked-in 202-row manifest.

No formal TRL has been assigned. Repository activity, test counts and sample totals are not a substitute for system-level validation against acceptance criteria in a relevant environment.

Fine-tuning remains blocked: labels are not adjudicated, vulnerability-positive and verified-negative ground truth is absent, and split-lineage/leakage controls need further validation.

## 4. Merged and active research work

PR #50 was merged on 2026-12-15 at `b191497b6732b98d03cb5212b889c424f4cbaddb`. It contributed:
- typed evidence ledger and schema;
- 70 additional pinned upstream candidates (60 previous candidates plus 10 XEX2);
- 30 generated regression fixtures;
- live scientific/materials dataset acquisition and qualification scripts/workflow;
- XEX2 static reanalysis script, tests and workflow;
- Assemblage ELF reanalysis workflow and audit changes;
- readiness and evidence documentation.

The PR description was not updated after the later audit/live-data findings. Treat this handoff and the execution log as the more recent checkpoint; a post-merge correction comment should also be present on PR #50.

PR #53 merged the source-family diversity policy. PR #54 merged workflow fixes for analyzer shell continuations and the scope auditor's per-domain revision pins. The current follow-up branch `research/live-tsv-test-fix-20261216` is in draft PR #55 and contains the final VizieR test-fixture escaping correction. Its live refresh run is in progress. The 202-row manifest remains unchanged.

## 5. Workflows and evidence semantics

Relevant workflows:
- `.github/workflows/live-domain-data-refresh.yml`
- `.github/workflows/xex-corpus-reanalysis.yml`
- `.github/workflows/assemblage-elf-reanalysis.yml`
- `.github/workflows/scope-evidence-audit.yml`
- `.github/workflows/ci.yml`

**Live data:** run `49652593768` succeeded at acquisition, snapshot validation and evidence generation. Artifact `16931114838` contains 40 records, 10 per domain, with source snapshots and per-record SHA-256. It reports 20 oracle agreements, 10 disagreements (all Zenodo CSV due blank-header normalization), and 10 ATNF records with no independent parser oracle. The ten Zenodo rows are license-marked CC-BY-4.0 but cannot be qualified until the corrected oracle passes. Do not import the old disagreeing rows.

**XEX2:** run `49652593746` succeeded: 10 requested, 10 completed, zero failed. Artifact `16932711573` reports analyzer revision `85e9a48e83dedf60c448eb2cf2f036573060813e`; all targets were statically parsed and none executed. SHA-1 checks matched the pinned upstream README. Sample-level licenses remain unknown.

**PE/Mach-O/.NET:** run `49652593742` succeeded: 30/30 analyzed at the pinned revision with 50 independent oracle agreements. Artifact `16933990293`.

**Scope audit:** run `49652594204` passed schema and qualification checks at 202 rows; 3/45 qualified. The auditor uses manifest-pinned `analysis_revision`, not mutable branch HEAD. Update that pin only when analyzer code changes; metadata-only ledger commits must not invalidate existing runs.

**Assemblage ELF:** run `49652593730` failed retrieving `index.jsonl` from Hugging Face dataset `changliu8541/assemblage-rust`, including after pinning revision `75927b9d8627ec485e5a74022a0d41bfedcc05e7`. Expected index SHA-256 is `d85a5d51662908827a828b2267356754d896431904a439469006420372d9f4d6`. The job log showed `HF_TOKEN` blank. Do not count failed retrieval as analysis evidence. Verify dataset access and secret configuration; never expose token contents.

**Full CI:** run `49652593821` had successful native, clean-package, host-binary and Windows containment jobs, but all Python 3.10/3.11/3.12 full-regression jobs failed collection because `zstandard` was not installed. A follow-up branch commit adds `zstandard>=0.23.0` to the CI test dependency install. Rerun the complete matrix; do not claim the failure fixed until verified.


## 7. Latest verified execution checkpoint — 2026-12-16

- **PR #53:** merged at `c850da79059ef63aad63ddd7c9aa078a7bce1ee4`; source-family diversity gate (minimum three families) is now mandatory.
- **PR #54:** merged at `077993eaa57522cdf81532c263cfde940f2e45b6`; corrected per-domain audit pin handling and analyzer workflow shell continuations.
- **PR #55:** open draft at `https://github.com/Midnight-Abyss/Morrow/pull/55`, branch `research/live-tsv-test-fix-20261216`, initial head `b97068d3f2daaad20c2fcdbbbabc8193be835210`. It fixes the VizieR no-data test fixture's double-escaped tabs/newlines.
- **Scope audit:** run `49660573784` success, 202 rows, 3/45 qualified (PE, Mach-O, .NET CLR), 42 pending. Per-domain pins honored.
- **PE/Mach-O/.NET:** run `49660573790` success, 30/30 analyzed, 50 oracle agreements, revision `077993eaa57522cdf81532c263cfde940f2e45b6`, artifact `16936992550`.
- **XEX2:** run `49660573886` success, 10/10 static parses, no execution, SHA-1 checks agree, revision `077993eaa57522cdf81532c263cfde940f2e45b6`, artifact `16934934475`. Licenses remain unknown.
- **Live refresh:** main run `49660573780` failed in a test fixture before acquisition. PR #55 rerun `49660751807` is in progress.
- **Assemblage ELF:** run `49660573995` failed because the pinned Hugging Face `index.jsonl` returned HTTP 404; `HF_TOKEN` was blank. Artifact `16937530592`. No ELF analysis is counted.
- **Full CI:** run `49660573749` was still running at last observation; PR #55 run `49660751816` queued.
- **Ground truth:** run `49660573916` queued; PR #55 run `49660751841` queued.
- **Critical policy:** the old live preview's 4/45 result is superseded. One source family cannot satisfy the three-family minimum. No live rows are imported; fine-tuning remains blocked.

## 8. Engineering safety and trust rules

Follow root `AGENTS.md`. Additional task-specific rules:
- Never execute, load, emulate with side effects, or invoke target-controlled code from acquired binaries.
- Treat archives, parsers, debug metadata, symbols, firmware, core dumps and network captures as hostile input.
- Enforce input size, recursion, CPU, memory, output and cancellation budgets.
- Keep provenance immutable: exact URL/path, repository, revision/release, byte size, SHA-256, license basis, build recipe/toolchain and lineage.
- Unknown license means excluded from redistribution and training eligibility until reviewed. Do not equate public availability with permission to redistribute or train.
- Do not silently reclassify synthetic fixtures as upstream artifacts.
- Never weaken, skip or delete tests to obtain green CI. Declare/install optional test dependencies in the relevant job.
- Distinguish parser acceptance, format identification, structural oracle agreement, vulnerability ground truth and security validation. They are not interchangeable.
- Avoid mutable source refs such as `main`, `master`, `latest`; pin immutable commit/tag/release/snapshot identities.
- Do not add heavyweight dependencies or runtime network requirements without a demonstrated need.

## 7. Current known blockers

1. The live-data refresh and preview audit passed: 40 records, 40 oracle agreements, 10 license-verified, 30 unknown; 4/45 qualified in the preview. The workflow has since gained an explicit acceptance gate; rerun once to validate that final gate. The preview remains uncommitted.
2. ATNF PSRCAT now has an independent state-machine/regex parser and ten agreeing comparisons. Keep it license-unknown until terms are reviewed.
3. Assemblage ELF index retrieval remains HTTP 404 at the pinned revision; `HF_TOKEN` was blank in the last run. Confirm access or select a verifiable immutable alternative.
4. Full CI run `49657601888` was cancelled while the branch was receiving successive commits. `zstandard>=0.23.0` is now installed by CI; rerun the full Python 3.10/3.11/3.12 matrix after the branch stops changing.
5. License review is unresolved for most new upstream binary candidates and 30 of the 40 live records.
6. Cloud-side corpus SHA-256 reconciliation and execution benchmarks have not been performed. Historical AWS instance was requested to stop; last observed state was `stopping`, not confirmed stopped. Do not restart without need/authorization.
7. Dataset lineage/split leakage checks and adjudicated vulnerability labels remain insufficient for fine-tuning.
8. The broad architecture gap register is documentary, not a completed source-code audit. Do not represent it as one.

## 8. Required reporting format

For every substantial task, report:
- **Objective** — exact target and scope.
- **Reconnaissance** — files/modules/callers/inputs examined.
- **Change** — paths and behavior altered.
- **Verification** — exact command/workflow, commit SHA, test counts and logs.
- **Evidence status** — upstream/compiled/generated/live/formal class; license status; hash verification; analysis revision; oracle status.
- **Residual risk / blockers** — explicit and bounded.
- **Next action** — one concrete resumable item.

Never use vague progress percentages without a measurable denominator and acceptance criteria. Keep separate completion measures for implementation, tests, domain evidence qualification, security validation and operational readiness.

## 9. Where to resume

Follow `NEXT_ACTIONS.md` in priority order. The latest live refresh succeeded with 40 records and 40/40 parser agreements; its 242-row preview qualifies 3/45 under the three-source-family gate. Keep all live rows preview-only. Rerun full CI and Windows PE ground-truth; acquire two more independent alloy source families; continue the Assemblage ELF access investigation. Do not count failed retrievals as analysis.

## 11. Latest Gaia oracle checkpoint — 2026-12-16

- **PR #56:** still open draft at https://github.com/Midnight-Abyss/Morrow/pull/56. Latest observed code head before continuity updates: a9e2833afb302573088734b7c66d56044455ad21.
- **Run 49661800712:** 40 records acquired; 30 independent parser agreements, 10 Gaia disagreements. Artifact 16936529130, SHA-256 e6b022f590d73d093c60ddeec2d25f04a314eac93f6a348bfbb524d7a6f9d5bd. Not accepted.
- **Root cause:** Gaia Source IDs in VizieR TSV contain leading whitespace. The custom parser stripped it; pandas oracle did not, so ten valid records were incorrectly marked disagree.
- **Fix in PR #56:** pandas oracle now strips the Source Series before comparing; a regression test uses a padded Gaia TSV row. The Gaia acquisition helper is now single-path and testable.
- **Fresh run:** 49662433564 live refresh in progress; 49662433548 CI pending; 49662433300 ground-truth in progress. Refresh before relying on status.
- **Current evidence status:** checked-in manifest 202 rows, 3/45 qualified under the three-source-family policy. No live records imported; no vulnerability labels; fine-tuning disabled.
- **Next:** verify PR #56 focused tests and full live refresh. Require 40/40 oracle agreements and inspect the new artifact. Only then evaluate whether to update the preview; do not import rows automatically.
## 14. Three-family alloy acquisition — PR #61

- **Merged implementation:** PR #60 at 8c7718c286ece03588bd68783df6b415130a685f added JARVIS-DFT 3D and OQMD acquisition helpers.
- **Validation PR:** draft PR #61 at https://github.com/Midnight-Abyss/Morrow/pull/61, branch `research/alloy-source-validation-20261216`.
- **JARVIS:** Figshare v10 DOI 10.6084/m9.figshare.6815699.v10; file 38521619; expected bytes 40,811,489; expected MD5 fb3e1eb80339a70ff313af1c644c1777; CC BY 4.0.
- **OQMD:** HTTPS REST API; selects binary metallic systems with stability <=0.1 eV/atom; response snapshot SHA-256 pinned; CC BY 4.0.
- **Selection:** ten stable metallic binary entries per source, disjoint element pairs across Zenodo/JARVIS/OQMD, explicit source_family_id values. Structure-level deduplication remains future work.
- **Acceptance gate:** 60 records, 60/60 independent parser agreements, 30 license-verified, 3 alloy source families, 262-row preview, 4/45 qualified. No checked-in manifest import.
- **Current live workflow:** run 49665881201 in progress at last check. Refresh run status and inspect retained test log artifact after completion.
- **Previous valid state:** 40-record live preview run 49662433564, 40/40 agreements, 15/15 source snapshot hashes and 40/40 canonical payload hashes independently verified; preview 242 rows, 3/45. It remains valid as the baseline until the new run passes.
- **Do not count JARVIS/OQMD as coverage until actual upstream downloads, licenses, hashes, oracles and source-family audit all pass.
## 15. Latest validation checkpoint — 2026-12-16

- **PR #61:** live run 49667389515 is in progress. All offline tests passed (live-data oracles, alloy acquisition tests, fetch validation and merge guards).
- **Prior failed run 49665881201:** source snapshots were downloaded successfully (JARVIS MD5/size matched; OQMD returned 1,000 rows), but the final guard incorrectly expected 30 distinct element pairs. Ten Zenodo rows actually represent four distinct element pairs; 10 JARVIS and 10 OQMD records still yielded 24 total distinct pairs.
- **Correction:** current selector requires element-disjoint sets across Zenodo, JARVIS and OQMD, and ten mutually element-disjoint pairs within each computational source. This is stricter than pair-only separation and avoids the invalid total-pair-count assumption.
- **PR #62:** Windows worker pipe fix. CI run 49666452577 passed all required jobs, including Windows Worker Containment; ground-truth run 49666452591 passed Windows PE, Linux ELF and macOS Mach-O. iOS native qualification 49666452604 is still in progress.
- **Do not claim:** JARVIS/OQMD coverage or 4/45 qualification until PR #61 run 49667389515 finishes and the 60-row artifact is independently inspected.
- **Next:** inspect PR #61 live artifact; confirm 60/60 oracles, 30 verified licenses, three families and 4/45 audit. Then complete iOS check and merge PR #62. Rerun full CI on updated main.
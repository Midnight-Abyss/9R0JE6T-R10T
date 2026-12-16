# Morrow — Persistent Execution Handoff

**Snapshot date:** 2026-12-16  
**Repository:** https://github.com/Midnight-Abyss/Morrow  
**Active engineering branch:** research/alloy-source-validation-20261216  
**Active draft PR:** [#61 — Validate three-family binary-alloy live acquisition](https://github.com/Midnight-Abyss/Morrow/pull/61)  
**Second open draft PR:** [#62 — Windows worker broken-pipe classification](https://github.com/Midnight-Abyss/Morrow/pull/62)  
**Latest known main SHA:** 5c622e043349a2822fa9fb78a9de179e7c89ee7f  
**Status:** ongoing engineering and research. Not release-ready. No formal TRL assigned.

> This handoff is a dated checkpoint, not a live status API. Refresh GitHub PR heads, main SHA, compare results, reviews and Actions before acting. Never rely on an earlier chat's mutable branch/run status.

## 1. Mandatory fresh-session startup

1. Confirm repository identity: Midnight-Abyss/Morrow. Do not confuse Morrow with the separate Reverse Forge project or use the unverified old AWS checkout path.
2. Read root AGENTS.md and CONTINUE_HERE.md.
3. Read docs/continuity/STATE.json, NEXT_ACTIONS.md, DECISIONS.md, EXECUTION_LOG.md and SESSION_START_PROMPT.md.
4. Refresh main SHA and both PRs #61/#62. Fetch exact head SHAs, draft/state, reviews, review threads, changed files and compare ahead/behind. PR #61 was one commit behind main and reported mergeable=false at the last check; its continuity queue file was reconciled with main, but mergeability must be refreshed.
5. Read training_data/manifests/scope_evidence_v2.json and recompute evidence-class counts. Last verified checked-in ledger: 45 domains, 202 rows: 140 upstream_binary, 10 compiled_upstream_source, 49 generated_fixture, 3 environment_sample.
6. Inspect Actions on the exact latest PR head. A workflow file is not proof of a run; a run starting is not proof of success. Inspect all failed steps and download/inspect artifacts.
7. Continue the top pending P0 item in NEXT_ACTIONS.md. Do not repeat successful acquisition, parser tests or CI jobs unless a newer commit invalidates their evidence.
8. At each meaningful checkpoint, update STATE.json, NEXT_ACTIONS.md and this handoff; append to EXECUTION_LOG.md; record durable policy changes in DECISIONS.md.

## 2. Current evidence and qualification

- Latest checked-in-manifest audit: run 49660573784, 3/45 qualified (PE, Mach-O, .NET CLR), 42 pending.
- Checked-in manifest remains 202 rows; no live rows imported.
- Fine-tuning is not ready: vulnerability labels are not adjudicated, no verified positive/negative ground truth exists, and split-lineage/leakage controls need further validation.
- Do not combine upstream binaries, compiled-upstream artifacts, generated fixtures, malformed/adversarial fixtures, live datasets, formal vectors or environment samples into one undifferentiated sample count.
- Unknown-license artifacts remain excluded from eligible real-world/training counts.
- Do not infer TRL from test count, feature count or corpus size.

## 3. PR #61 — live alloy acquisition

Last completed live refresh run: 49667389515.

- Acquired 60 records: 30 alloy records (10 each Zenodo, JARVIS-DFT 3D, OQMD), plus 10 Gaia DR3 SB1, 10 ATNF PSRCAT and 10 PubChem.
- Independent parser oracles: 60/60 agree, zero disagreements.
- License status: 30 verified CC-BY-4.0 (the alloy sources); 30 unknown (Gaia/ATNF/PubChem).
- Preview size: 262 rows. Artifact 16940850750, SHA-256 4f76e9a8d728138b5bfc437dccefc254a936ccdda67858306dbc303048d6f4bf.
- The workflow failed at the final acceptance gate: it reported 3/45 qualified, not 4/45. Artifact inspection showed only ten Zenodo alloy records counted as eligible; the JARVIS Figshare DOI and OQMD api-snapshot-sha256 identifiers were rejected by the old immutable-revision validator. The same run falsely attributed analysis to historical commit 03e1a84..., although that historical code did not yet contain JARVIS/OQMD support.

Fixes now committed on PR #61 but not yet verified by a fresh workflow run:

- Auditor accepts versioned Figshare DOI and content-addressed OQMD API snapshot identifiers.
- Live workflow records the actual checked-out commit using git rev-parse HEAD.
- Preview merger advances an affected domain's analysis_revision only if that domain has no pre-existing evidence. It fails closed if the migration could invalidate existing evidence.
- CSV oracle dispatch is based on CSV format rather than one exact filename.
- Regression tests cover immutable source identifiers, preview pin migration, non-invalidation and CSV filename-independent dispatch.

**Next acceptance:** rerun PR #61 on its latest head. Require 60 records, 60/60 oracle agreements, 30 verified licenses, 30 eligible alloy records across three independent source families, and 4/45 qualified in the preview audit. The checked-in manifest must remain unchanged; no automatic import. Inspect exact analysis revision and source snapshot hashes in the artifact.

## 4. PR #62 — Windows worker containment

PR #62 remains open/draft; do not merge without explicit user approval.

- CI run 49666452577: all required jobs passed, including Rust/C, clean wheel builds, Python 3.10/3.11/3.12 security/regression, native builds and Windows worker containment.
- Ground-truth run 49666452591: Windows PE, Linux ELF and macOS Mach-O passed.
- iOS qualification run 49666452604: passed.
- Review the PR diff and final checks independently before any merge decision.

## 5. Outstanding blockers and operating constraints

- Assemblage ELF: blocked. Hugging Face returned HTTP 404 for the pinned index at revision 75927b9d8627ec485e5a74022a0d41bfedcc05e7; HF_TOKEN was blank. Expected index SHA-256: d85a5d51662908827a828b2267356754d896431904a439469006420372d9f4d6. User must add a read-scoped HF_TOKEN secret or authorize another authenticated retrieval path. Do not change the immutable revision or accept an unverified index.
- Cloud: EC2 instance i-022093c0306a1e251 in ap-south-1 was last observed in stopping state; stopped status was not confirmed. No corpus rehash or benchmarks have been performed. Do not restart without explicit need and cost review.
- Benchmarks: still pending; measure worker counts 1/2/4, cold/warm latency p50/p95, throughput, RSS, CPU, queue wait, failures and completeness, tied to exact commit/environment/corpus hashes.
- No target binaries may be executed. Use bounded static analysis only.
- No merge, deploy, force-push, delete, cloud restart/provisioning or paid service without explicit authorization.
- User expects implementation and verification, not status-only planning. Keep work batched, but never inflate completion or claim an unverified workflow passed.

## 6. Immediate execution order

1. Refresh PR #61 current head and Actions. Verify the latest audit constants and merge-preview pin migration.
2. If no workflow ran on the latest commit, determine why; do not treat prior run 49667389515 as a passing result.
3. Fix any test/audit defects and rerun until the preview meets 4/45 without modifying the checked-in manifest.
4. Resolve PR #61's one-commit divergence with main and confirm mergeability; do not merge.
5. Review PR #62 and retain it as draft pending explicit approval.
6. Return to the Assemblage ELF access blocker and then prioritize remaining domains with zero eligible upstream samples.
7. Keep STATE, queue, decision register and log synchronized at every handoff.


# Morrow — Persistent Execution Handoff

**Snapshot date:** 2026-12-16  
**Repository:** https://github.com/Midnight-Abyss/Morrow  
**Current branch:** main  
**Latest verified main SHA:** e77e91a49c919b4371590272ae7e69895b2dbd18  
**Recent merges:** PR #61 at 458b93ce64f6d056f309fed4265d080bb7d8f458; PR #62 at e77e91a49c919b4371590272ae7e69895b2dbd18  
**Status:** ongoing engineering and research. Not release-ready. No formal TRL assigned.

> This is a dated checkpoint, not a live status API. Refresh main SHA, open PRs and Actions before acting.

## 1. Mandatory fresh-session startup

1. Confirm repository identity: `Midnight-Abyss/Morrow`. Do not confuse Morrow with the separate Reverse Forge project.
2. Read root `AGENTS.md` and `CONTINUE_HERE.md`.
3. Read `docs/continuity/STATE.json`, `NEXT_ACTIONS.md`, `DECISIONS.md`, `EXECUTION_LOG.md` and `SESSION_START_PROMPT.md`.
4. Refresh main SHA, open PRs, workflow runs, reviews and changed files. Do not rely on stale IDs or statuses in a prior chat.
5. Read `training_data/manifests/scope_evidence_v2.json` and recompute evidence-class counts. The checked-in manifest was still 202 rows at the latest verified checkpoint; live evidence was preview-only and not imported.
6. Continue the highest-priority pending item in `NEXT_ACTIONS.md`. Inspect actual workflow logs and artifacts before recording acceptance.
7. At each meaningful checkpoint, update `STATE.json`, `NEXT_ACTIONS.md` and this handoff; append to `EXECUTION_LOG.md`; record durable policy changes in `DECISIONS.md`.

## 2. Latest verified checkpoint

- Main: `e77e91a49c919b4371590272ae7e69895b2dbd18`.
- PR #61 merged: three-family binary-alloy acquisition validation.
- PR #62 merged: Windows worker broken-pipe classification.
- Live preview workflow run `49741069650` passed:
  - 60 records acquired; 60/60 independent parser-oracle agreements.
  - 30 alloy records license-verified CC-BY-4.0 across Zenodo, JARVIS-DFT and OQMD.
  - Three independent alloy source families; `binary_alloys` qualifies in preview.
  - 262 preview rows; 4/45 domains qualified, 41 pending.
  - 30 additional records have unknown licensing and remain ineligible.
  - Artifact `16973300131`, SHA-256 `030af595372752293f97d73e7a1bd3c5a278b3d939090c5ec617b81a45098826`.
  - Analyzer revision `7833ec10f72f0ab3e5c7cf2103a1a3ee063be7b5`.
- The preview gate did not mutate the checked-in manifest. Live rows imported: zero.
- Main ground-truth run `49741179550`: Windows PE, Linux ELF and macOS Mach-O compiled corpora passed.
- Main CI run `49741179530` completed successfully: Python 3.10/3.11/3.12 regression, Rust/C, native builds, host-binary qualification, Windows containment and Release Evidence & Provenance all passed.
- Main iOS run `49741179540` is incomplete: device and simulator static libraries built, but simulator boot was cancelled; XCFramework, Swift integration and artifact upload were skipped. Job `153230075026` still appeared active, and GitHub rejected rerun while the containing run was active.
- Fine-tuning remains disabled. No adjudicated vulnerability-positive/verified-negative ground truth exists.
- No formal TRL is assigned.

## 3. Evidence and corpus rules

- Keep upstream binaries, compiled-upstream artifacts, generated fixtures, malformed/adversarial fixtures, live datasets, formal vectors and environment samples as separate evidence classes.
- Unknown-license artifacts are excluded from eligible real-world and training counts.
- Parser agreement validates data interpretation, not vulnerability ground truth.
- Three source families are required for domain qualification; source-family diversity is not proof of structural uniqueness. Structure-level deduplication remains follow-up work.
- Do not import live preview rows without explicit, separately reviewed acceptance.
- Do not fine-tune on parser output, heuristic alerts or synthetic labels presented as ground truth.

## 4. Outstanding work and blockers

1. Resolve/retry iOS run `49741179540` after its containing job leaves the active state. Simulator boot was cancelled; XCFramework and Swift integration did not run. Main CI `49741179530` is fully green.
2. Assemblage ELF remains blocked: the pinned Hugging Face index retrieval previously returned HTTP 404 at revision `75927b9d8627ec485e5a74022a0d41bfedcc05e7`; `HF_TOKEN` was blank. Expected index SHA-256: `d85a5d51662908827a828b2267356754d896431904a439469006420372d9f4d6`. Add a read-scoped Actions secret or obtain explicit authorization for another authenticated retrieval path. Do not change the pinned revision or accept an unverified index.
3. Complete lineage-aware structure deduplication for alloy records; disjoint element pairs are only a first-line guard.
4. Build the adjudicated vulnerability label taxonomy, independent positive/negative oracle suite, negative controls and lineage-aware split/leakage checks before fine-tuning.
5. Establish performance baselines at worker concurrency 1/2/4, cold/warm, normal/malformed/worst-case inputs. Record p50/p95 latency, throughput, RSS, CPU, queue wait, failures and completeness, tied to exact commit, environment, corpus hashes and configuration.
6. Prioritize real-world upstream samples for the remaining 41 domains, starting with domains with zero eligible source families.
7. Cloud: EC2 instance `i-022093c0306a1e251` in `ap-south-1` was last observed in `stopping`; stopped state was not confirmed. No corpus rehash or benchmark was performed. Do not restart or provision billable cloud resources without explicit need and cost review.

## 5. Non-negotiable operating constraints

- Do not execute acquired target binaries. Static parsing and bounded analysis only.
- Do not count fixtures as real-world samples.
- Do not claim a test, workflow, benchmark, cloud inventory or analysis passed without its actual output.
- Do not merge, deploy, force-push, delete data, or start billable cloud infrastructure without explicit authorization.
- Keep implementation, test status, evidence qualification, security validation and operational readiness distinct. Do not infer TRL from feature counts or CI alone.
- User expects batched implementation and verification, not status-only planning; do not sacrifice evidence quality for speed.

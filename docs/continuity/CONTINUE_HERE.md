# Morrow — Persistent Execution Handoff

**Snapshot date:** 2026-12-16  
**Repository:** https://github.com/Midnight-Abyss/Morrow  
**Current branch:** main  
**Latest verified main SHA:** e69497bfd140d41ef67c3b71c3adcfa8dc4b718e  
**Recent merges:** PR #63 at e2c37f7222f3f71458e73cfc051a5350e9584320; PR #64 at 434c10bd1a7d5f15de4394f7503008fb92eeb595; PR #65 at e69497bfd140d41ef67c3b71c3adcfa8dc4b718e (in addition to PRs #61/#62)  
**Status:** ongoing engineering and research. Not release-ready. No formal TRL assigned.

> This is a dated checkpoint, not a live status API. Refresh main SHA, open PRs and Actions before acting.

## 1. Mandatory fresh-session startup

1. Confirm repository identity: `Midnight-Abyss/Morrow`. Do not confuse Morrow with the separate Reverse Forge project.
2. Read root `AGENTS.md` and `CONTINUE_HERE.md`.
3. Read `docs/continuity/STATE.json`, `NEXT_ACTIONS.md`, `DECISIONS.md`, `EXECUTION_LOG.md` and `SESSION_START_PROMPT.md`.
4. Refresh main SHA, open PRs, workflow runs, reviews and changed files. Do not rely on stale IDs or statuses in a prior chat.
5. Read `training_data/manifests/scope_evidence_v2.json` and recompute evidence-class counts. The checked-in typed manifest now has 222 rows and 5/45 qualified domains. The 45×10 evidence ledger has 533 domain-appropriate units; evidence classes remain separate. Live alloy records remain preview-only and are not imported into the typed ledger.
6. Continue the highest-priority pending item in `NEXT_ACTIONS.md`. Inspect actual workflow logs and artifacts before recording acceptance.
7. At each meaningful checkpoint, update `STATE.json`, `NEXT_ACTIONS.md` and this handoff; append to `EXECUTION_LOG.md`; record durable policy changes in `DECISIONS.md`.

## 2. Latest verified checkpoint

- Main: `6dae01670192d4a9fb14d86d7b19522ee5963d10`.
- PR #63 merged: alloy structure lineage, explicit JARVIS Cartesian / OQMD fractional coordinate conventions and exact-provider structure fingerprints.
- PR #64 merged: ten licensed upstream Maven JARs and ten representative JVM classfiles from ten canonical source repositories.
- PR #65 merged: audited JVM evidence import into the typed ledger and 45×10 manifest.
- PR #66 merged: continuity/readiness checkpoint.
- Draft PR #67 updates the live-preview gate to six qualified domains and finalizes the latest workflow-state documentation.
- **Typed evidence audit:** main run `49748909734` passed schema validation and readiness checks. Ledger: 222 rows; 5/45 qualified (PE, Mach-O, .NET CLR, JVM class, JVM JAR); 40 pending. Evidence classes: 160 upstream binary, 10 compiled-upstream-source, 49 generated fixtures, 3 environment samples.
- **45×10 ledger:** 533 domain-appropriate evidence units. This is not 533 upstream binaries. The JVM class and JAR domains each now contain ten upstream Apache-2.0 artifacts plus ten separately counted generated fixtures.
- **JVM corpus:** run `49748400025` passed ten JAR and ten classfile static analyses, ten independent source families, and 20/20 independent parser-oracle agreements. Manifest: `training_data/manifests/jvm_upstream_corpus.json`; artifact `16974449527`; analyzer revision `e7096601b1c5759854d8e9af75e5b43f608ed65c`. Import workflow run `49748843121`.
- **Alloy live preview:** latest main run `49748909763` produced a 282-row preview with 60/60 parser-oracle agreements, 20 structure-bearing JARVIS/OQMD records and three alloy source families. The preview audit passed at 6/45 (five checked-in domains plus preview-qualified `binary_alloys`), but the workflow failed its stale expected-four assertion. JARVIS coordinates are Cartesian; OQMD coordinates are fractional. Thirty records are license-verified CC-BY-4.0; thirty remain license-unknown. The pinned OQMD fallback was used and SHA-256 verified (`11382409a8ca4073a9f77f6c4af24d060ff8a8b4a2315e03806a1bfb1b6ce1fb`). Artifact `16974978785`, SHA-256 `a11b3ec70878bf7efbbffdf91aa14a6532ac9e454f0c1c4163db37a9af4d353f`. **No live rows were imported.** The live-refresh gate is updated to expect six in draft PR #67; rerun after merge.
- **Full CI:** run `49745469582` passed all 16 required jobs on PR #63's branch, including Python 3.10/3.11/3.12, Rust/C, native builds, ELF/PE/Mach-O qualification, Windows containment and release evidence. A fresh full CI run on the post-merge main SHA is not yet confirmed.
- **Post-merge main workflows:** scope audit `49748909734` passed; real-world corpus reanalysis `49748909768`, XEX2 reanalysis `49748909738` and ground-truth PE/ELF/Mach-O corpus `49748909778` passed. Live refresh `49748909763` failed only because its final assertion still expected four domains; its preview audit returned six. Assemblage ELF `49748909668` failed again with blank `HF_TOKEN` and HTTP 404 for the pinned index; no ELF sample was analyzed. iOS run `49748909764` built device and Simulator static libraries, but simulator boot was cancelled and XCFramework/Swift integration steps were skipped.
- Fine-tuning remains disabled. No adjudicated vulnerability-positive/verified-negative ground truth exists.
- No formal TRL is assigned. Five qualified domains and 533 mixed-class evidence units do not establish TRL 8 or production readiness.

## 3. Evidence and corpus rules

- Keep upstream binaries, compiled-upstream artifacts, generated fixtures, malformed/adversarial fixtures, live datasets, formal vectors and environment samples as separate evidence classes.
- Unknown-license artifacts are excluded from eligible real-world and training counts.
- Parser agreement validates data interpretation, not vulnerability ground truth.
- Three source families are required for domain qualification; source-family diversity is not proof of structural uniqueness. Structure-level deduplication remains follow-up work.
- Do not import live preview rows without explicit, separately reviewed acceptance.
- Do not fine-tune on parser output, heuristic alerts or synthetic labels presented as ground truth.

## 4. Outstanding work and blockers

1. Rerun live refresh after updating the stale expected-domain gate from four to six. The prior preview audit was 6/45; no live rows were imported.
2. Resolve the blank HF_TOKEN blocker for Assemblage ELF and rerun the pinned index acquisition; no sample was analyzed in run `49748909668`.
3. Rerun iOS qualification with a bootable simulator; complete XCFramework assembly and Swift API integration. Device and Simulator static libraries built, but the simulator boot was cancelled.
4. Complete lineage-aware alloy structure deduplication. Current hashes identify exact provider representations only; implement spglib-backed normalization and cross-source matching before claiming symmetry-equivalent structure detection.
5. Build the adjudicated vulnerability label taxonomy, independent positive/negative oracle suite, negative controls and lineage-aware split/leakage checks before fine-tuning.
6. Establish performance baselines at worker concurrency 1/2/4, cold/warm, normal/malformed/worst-case inputs. Record p50/p95 latency, throughput, RSS, CPU, queue wait, failures and completeness, tied to exact commit, environment, corpus hashes and configuration.
7. Expand real-world upstream acquisition for the remaining 40 typed-unqualified domains. Prioritize a.out (3/10 upstream candidates), NE (2/10), LE/LX (5/10), Intel HEX (7/10), eBPF (3/10), kernel modules (3/10) and core dumps (7/10); several other binary-format domains remain fixture-heavy. Do not count fixtures or unknown-license samples as eligible upstream evidence.
8. Assemblage ELF reanalysis `49748909668` failed again: `HF_TOKEN` was blank and the pinned index request returned HTTP 404. No ELF sample was analyzed. Add a read-scoped repository Actions secret and rerun.
9. Cloud: EC2 instance `i-022093c0306a1e251` in `ap-south-1` was last observed in `stopping`; stopped state was not confirmed. No corpus rehash or benchmark was performed. Do not restart or provision billable cloud resources without explicit need and cost review.

## 5. Non-negotiable operating constraints

- Do not execute acquired target binaries. Static parsing and bounded analysis only.
- Do not count fixtures as real-world samples.
- Do not claim a test, workflow, benchmark, cloud inventory or analysis passed without its actual output.
- Do not merge, deploy, force-push, delete data, or start billable cloud infrastructure without explicit authorization.
- Keep implementation, test status, evidence qualification, security validation and operational readiness distinct. Do not infer TRL from feature counts or CI alone.
- User expects batched implementation and verification, not status-only planning; do not sacrifice evidence quality for speed.

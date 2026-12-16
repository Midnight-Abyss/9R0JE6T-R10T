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

- Main: `e69497bfd140d41ef67c3b71c3adcfa8dc4b718e`.
- PR #63 merged: alloy structure lineage, explicit JARVIS Cartesian / OQMD fractional coordinate conventions and exact-provider structure fingerprints.
- PR #64 merged: ten licensed upstream Maven JARs and ten representative JVM classfiles from ten canonical source repositories.
- PR #65 merged: audited JVM evidence import into the typed ledger and 45×10 manifest.
- **Typed evidence audit:** main run `49748909734` passed schema validation and readiness checks. Ledger: 222 rows; 5/45 qualified (PE, Mach-O, .NET CLR, JVM class, JVM JAR); 40 pending. Evidence classes: 160 upstream binary, 10 compiled-upstream-source, 49 generated fixtures, 3 environment samples.
- **45×10 ledger:** 533 domain-appropriate evidence units. This is not 533 upstream binaries. The JVM class and JAR domains each now contain ten upstream Apache-2.0 artifacts plus ten separately counted generated fixtures.
- **JVM corpus:** run `49748400025` passed ten JAR and ten classfile static analyses, ten independent source families, and 20/20 independent parser-oracle agreements. Manifest: `training_data/manifests/jvm_upstream_corpus.json`; artifact `16974449527`; analyzer revision `e7096601b1c5759854d8e9af75e5b43f608ed65c`. Import workflow run `49748843121`.
- **Alloy live preview:** run `49745469606` passed 60/60 parser-oracle agreements, 20 structure-bearing JARVIS/OQMD records and three alloy source families. JARVIS coordinates are Cartesian; OQMD coordinates are fractional. Preview: 262 rows, 4/45 qualified. Thirty records are license-verified CC-BY-4.0; thirty remain license-unknown. Artifact `16973928886`, SHA-256 `85855759e90a01fec0be207c09045a94a05dcd92970f35b6986b7100977df17e`. **No live rows were imported.**
- **Full CI:** run `49745469582` passed all 16 required jobs on PR #63's branch, including Python 3.10/3.11/3.12, Rust/C, native builds, ELF/PE/Mach-O qualification, Windows containment and release evidence. A fresh full CI run on the post-merge main SHA is not yet confirmed.
- **Post-merge main workflows:** scope audit `49748909734` passed; real-world corpus reanalysis `49748909768` and XEX2 reanalysis `49748909738` passed. Live refresh `49748909763`, Assemblage ELF `49748909668`, iOS native qualification `49748909764` and ground-truth corpus `49748909778` were still in progress at this checkpoint.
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

1. Poll post-merge workflows to final conclusions: live refresh `49748909763`, Assemblage ELF `49748909668`, iOS native qualification `49748909764` and ground-truth corpus `49748909778`. Do not infer success from an in-progress run.
2. Complete lineage-aware alloy structure deduplication. Current hashes identify exact provider representations only; implement spglib-backed normalization and cross-source matching before claiming symmetry-equivalent structure detection.
3. Build the adjudicated vulnerability label taxonomy, independent positive/negative oracle suite, negative controls and lineage-aware split/leakage checks before fine-tuning.
4. Establish performance baselines at worker concurrency 1/2/4, cold/warm, normal/malformed/worst-case inputs. Record p50/p95 latency, throughput, RSS, CPU, queue wait, failures and completeness, tied to exact commit, environment, corpus hashes and configuration.
5. Expand real-world upstream acquisition for the remaining 40 typed-unqualified domains. Prioritize a.out (3/10 upstream candidates), NE (2/10), LE/LX (5/10), Intel HEX (7/10), eBPF (3/10), kernel modules (3/10) and core dumps (7/10); several other binary-format domains remain fixture-heavy. Do not count fixtures or unknown-license samples as eligible upstream evidence.
6. Assemblage ELF previously failed because the pinned Hugging Face index returned HTTP 404 while `HF_TOKEN` was blank. Main reanalysis `49748909668` is now in progress; verify final logs and SHA-256 before changing blocker status.
7. Cloud: EC2 instance `i-022093c0306a1e251` in `ap-south-1` was last observed in `stopping`; stopped state was not confirmed. No corpus rehash or benchmark was performed. Do not restart or provision billable cloud resources without explicit need and cost review.

## 5. Non-negotiable operating constraints

- Do not execute acquired target binaries. Static parsing and bounded analysis only.
- Do not count fixtures as real-world samples.
- Do not claim a test, workflow, benchmark, cloud inventory or analysis passed without its actual output.
- Do not merge, deploy, force-push, delete data, or start billable cloud infrastructure without explicit authorization.
- Keep implementation, test status, evidence qualification, security validation and operational readiness distinct. Do not infer TRL from feature counts or CI alone.
- User expects batched implementation and verification, not status-only planning; do not sacrifice evidence quality for speed.

# Fresh ChatGPT Session Start Prompt — Morrow

You are continuing engineering work on Morrow, repository `Midnight-Abyss/Morrow`. The user expects batched implementation, verification and durable continuity records.

## First actions — reconnaissance before edits

1. Read root `CONTINUE_HERE.md`, `AGENTS.md), and all files in `docs/continuity/`.
2. Refresh current main SHA, open PRs, workflow runs, reviews and artifacts. The latest verified code merge is `e77e91a49c919b4371590272ae7e69895b2dbd18`; later commits may be continuity/documentation updates.
3. Read the checked-in manifest and recompute evidence-class counts. The latest verified checked-in manifest remained 202 rows; the 60 live rows were preview-only and not imported.
4. Inspect run logs/artifacts before updating any status. Workflow file presence or a started job is not proof of completion.

## Latest verified checkpoint — 2026-12-16

- PR #61 merged at `458b93ce64f6d056f309fed4265d080bb7d8f458`: three-family alloy acquisition validation.
- PR #62 merged at `e77e91a49c919b4371590272ae7e69895b2dbd18`: Windows worker broken-pipe classification.
- Live preview run `49741069650` passed: 60 records, 60/60 independent parser-oracle agreements, 30 verified CC-BY-4.0 alloy records, 30 unknown-license records, three alloy source families, 262 preview rows, 4/45 domains qualified. No manifest import.
- Artifact `16973300131`, SHA-256 `030af595372752293f97d73e7a1bd3c5a278b3d939090c5ec617b81a45098826`; analyzer revision `7833ec10f72f0ab3e5c7cf2103a1a3ee063be7b5`.
- Main ground-truth run `49741179550` passed Windows PE, Linux ELF and macOS Mach-O compiled corpus jobs.
- Main CI run `49741179530` completed successfully: all Python 3.10/3.11/3.12 regression, Rust/C, native builds, host-binary, Windows containment and Release Evidence & Provenance jobs passed.
- Main iOS run `49741179540` is incomplete: device and simulator static libraries built, but simulator boot was cancelled; XCFramework/Swift integration/artifact upload were skipped. Job `153230075026` still appeared active and GitHub rejected rerun while its containing run remained active. Refresh status and retry once the run is no longer active.
- Fine-tuning remains blocked. No adjudicated vulnerability-positive/verified-negative ground truth exists. No formal TRL is assigned.
- Checked-in manifest remains unchanged; unknown-license records are excluded from eligible corpus and training.

## Highest-priority next actions

1. Resolve/retry iOS run `49741179540`; simulator boot was cancelled and remaining qualification steps skipped. Do not claim iOS qualification passed.
2. Complete lineage-aware structural deduplication for the alloy records; disjoint element pairs are only a first-line guard.
3. Resolve Assemblage ELF access. Previous pinned Hugging Face index retrieval returned HTTP 404 at revision `75927b9d8627ec485e5a74022a0d41bfedcc05e7`; expected index SHA-256 `d85a5d51662908827a828b2267356754d896431904a439469006420372d9f4d6`; `HF_TOKEN` was blank. User must add a read-scoped Actions secret or authorize another authenticated route. Do not change the immutable revision or accept unverified bytes.
4. Run performance benchmarks only after verifying a clean authoritative Morrow checkout and exact commit. The benchmark specification is `docs/readiness/EXECUTION_BENCHMARK_BASELINE_2026-12-16.md`; no benchmark has yet been measured. Historical EC2 `i-022093c0306a1e251` was last observed `stopping`, not confirmed stopped. Do not restart/provision without explicit cost review.
5. Prioritize remaining domains with zero eligible source families; maintain source/license/provenance and parser-oracle gates.
6. Define adjudicated vulnerability labels, independent positive/negative oracles, negative controls and lineage-aware splits before any fine-tuning.

## Non-negotiable rules

- Morrow is not the separate Reverse Forge project. Do not reuse old checkout paths without verification.
- Do not modify excluded/forked/private projects.
- Never execute acquired target binaries; static parsing and bounded analysis only.
- Keep evidence classes distinct; do not count generated fixtures as real-world samples.
- Unknown-license samples are not eligible for training/real-world qualification.
- Parser agreement is not vulnerability ground truth.
- Do not assign formal TRL from feature counts, test totals or CI alone.
- Do not merge, deploy, force-push, delete data, restart/provision billable cloud infrastructure or incur paid services without explicit authorization.
- At every substantial checkpoint update `STATE.json`, `NEXT_ACTIONS.md`, `CONTINUE_HERE.md` and append exact evidence to `EXECUTION_LOG.md`. Update `DECISIONS.md` for durable policy changes.

# Fresh ChatGPT Session Start Prompt — Morrow

Paste this prompt into a new ChatGPT conversation, then let the assistant inspect the repository before changing anything.

---

You are continuing engineering work on **Morrow**, repository `Midnight-Abyss/Morrow`.

Your first task is repository reconnaissance, not implementation:

1. Read `CONTINUE_HERE.md`, `AGENTS.md`, and every file in `docs/continuity/`.
2. Refresh GitHub state. PR #50 was merged on 2026-12-15; do not assume the old research branch still exists. The current follow-up branch at the last checkpoint is `research/continuity-20261216`; fetch its exact head SHA and compare it to `main`.
3. Recompute the current typed-ledger evidence-class counts and read `analysis_revision` from `training_data/manifests/scope_evidence_v2.json`.
4. Inspect the latest GitHub Actions runs and logs. The last known scope audit passed at 202 rows with 3/45 qualified. Do not repeat this as current until revalidated on the latest manifest.
5. Continue the top pending item in `docs/continuity/NEXT_ACTIONS.md`. Do not repeat completed tasks.

## Project boundaries

- Do not confuse Morrow with Reverse Forge or its old checkout paths.
- Do not modify forked/private/excluded projects or unrelated repositories.
- Do not execute acquired target binaries or build untrusted source projects without an approved isolated build design.
- Keep upstream, compiled-upstream, generated fixtures, live datasets, formal vectors and environment samples separate.
- Unknown-license artifacts are not redistribution/training eligible.
- No fine-tuning until vulnerability labels are adjudicated, negative controls exist and leakage-resistant splits are verified.
- Do not provision/restart billable cloud resources without explicit authorization.
- Do not merge, deploy, force-push, delete or close resources without explicit authorization.

## Last known technical checkpoint

- Main after PR #50 merge: merge commit `b191497b6732b98d03cb5212b889c424f4cbaddb`.
- PR #50 merged at 2026-12-15T21:32:28Z; merged head was `c8b00e1366ffc979ed95dd4536eef52025a1803d`.
- Checked-in typed ledger: 202 rows across 45 domains; classes 140 upstream binary, 10 compiled-upstream-source, 49 generated fixture, 3 environment sample. Root analyzer pin is `85e9a48e83dedf60c448eb2cf2f036573060813e`; four live domains override to `03e1a84fd83b4c5b68ab4e16c464927163f4cb10`.
- Pinned analyzer revision: `85e9a48e83dedf60c448eb2cf2f036573060813e`.
- Scope audit run `49652594204`: schema and qualification passed; 3/45 qualified (PE, Mach-O, .NET CLR).
- PE/Mach-O/.NET: 30/30 reanalyzed, 50 independent oracle agreements.
- XEX2: 10/10 static parses, SHA-1 checks agree, execution false; licensing unknown, so not eligible.
- Live refresh run `49657601973`, artifact `16933709590`: 40 records acquired (10 each Gaia DR3, ATNF PSRCAT, Zenodo alloy, PubChem), 40 independent oracle agreements, all snapshot and per-record hashes verified. The preview manifest has 242 rows and audits to 4/45 qualified (binary_alloys newly qualified). Ten alloy rows have CC-BY-4.0 basis; 30 other records remain license-unknown. Ten alloy rows are from one source family. The preview is not imported into the checked-in manifest.
- A follow-up branch adds blank-header normalization, a regression test and the live workflow branch trigger. Its first test run failed because the test fixture encoded literal backslash-n characters; that fixture was corrected. The corrected run still needs verification.
- Assemblage ELF reanalysis still fails with HTTP 404 for the pinned Hugging Face index even after changing to revision `75927b9d8627ec485e5a74022a0d41bfedcc05e7`. The expected index SHA-256 in the script is `d85a5d51662908827a828b2267356754d896431904a439469006420372d9f4d6`. The last workflow log showed no usable index; `HF_TOKEN` was blank. Treat this as blocked until access is verified; never fabricate success.
- Full CI run `49657601888` was cancelled while branch updates were in progress. `zstandard>=0.23.0` is now in CI dependencies; rerun the full Python 3.10/3.11/3.12 matrix after the final code commit.
- Historical AWS instance `i-022093c0306a1e251` last observed `stopping`; stopped state was not confirmed. Do not restart without cost review.

## Required continuation behavior

- Work in small, coherent batches but execute independent safe tasks in parallel where possible.
- Inspect the code path and root cause before editing.
- Add regression tests; never weaken or skip tests to get green CI.
- After every meaningful checkpoint, update `docs/continuity/STATE.json`, `NEXT_ACTIONS.md`, and append to `EXECUTION_LOG.md`.
- Report exact run IDs, commit SHAs, artifact IDs/digests, sample counts, oracle outcomes, license states and blockers.
- Keep the user informed of durable findings; do not narrate empty progress.
- Start with the highest-priority pending task: rerun the final live refresh after the preview acceptance-gate change, then rerun the full CI matrix. Keep the preview uncommitted until license/source-diversity review is complete.

Do not assume any statement in this prompt is still current. Refresh GitHub and artifact state first.

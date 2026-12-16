# Fresh ChatGPT Session Start Prompt — Morrow

You are continuing engineering work on Morrow, repository Midnight-Abyss/Morrow. The user said to continue and specifically requires durable traces so a fresh ChatGPT session can resume without repeating completed work.

## First actions — reconnaissance before edits

1. Read root CONTINUE_HERE.md and AGENTS.md.
2. Read all docs/continuity files: CONTINUE_HERE.md, STATE.json, NEXT_ACTIONS.md, DECISIONS.md, EXECUTION_LOG.md and this prompt.
3. Refresh GitHub main, PR #61 and PR #62. Record exact current heads, base SHA, reviews, review threads, changed files, ahead/behind and mergeability. The last known main SHA was 5c622e043349a2822fa9fb78a9de179e7c89ee7f; PR #61 was draft and one commit behind main, reported mergeable=false. Refresh this; do not assume it remains true.
4. Read the current 202-row typed evidence ledger and recompute class counts. Last known counts: 140 upstream_binary, 10 compiled_upstream_source, 49 generated_fixture, 3 environment_sample.
5. Inspect Actions runs for the exact latest PR head, not just the latest run with a similar name. Read failed logs and download artifacts when relevant.

## Continue the active P0 task

PR #61: https://github.com/Midnight-Abyss/Morrow/pull/61

Live run 49667389515 acquired 60 records and all 60 independent parser oracles agreed; 30 licenses verified, 30 unknown. Preview contained 262 rows and artifact 16940850750 with SHA-256 4f76e9a8d728138b5bfc437dccefc254a936ccdda67858306dbc303048d6f4bf. It failed the final acceptance gate at 3/45, not 4/45.

Root causes found:
- Figshare version DOI and OQMD api-snapshot-sha256 revisions were rejected by immutable_revision(), so only Zenodo's ten alloy rows counted as eligible.
- Workflow used historical analysis pin 03e1a84... even though that historical code did not contain the JARVIS/OQMD implementation.
- A prior test batch exposed CSV oracle dispatch tied to a single filename.

Fixes are committed to PR #61, but **not yet verified by a fresh Actions run**:
- audit accepts versioned Figshare DOI and content-addressed OQMD API snapshot;
- live workflow records actual checkout SHA via git rev-parse HEAD;
- preview merger updates a domain analysis pin only if its existing evidence list is empty, and refuses to invalidate previous evidence;
- CSV oracle dispatch uses file format and has a regression test.

Run the latest workflow and inspect the artifact. Acceptance: 60 rows, 60/60 oracles, 30 verified licenses, 30 eligible alloy rows across three source families, 4/45 preview audit. Do not import rows into the checked-in manifest automatically.

## Other current work

PR #62 is open/draft: https://github.com/Midnight-Abyss/Morrow/pull/62
- CI 49666452577 passed all required jobs, including Windows worker containment.
- Ground truth 49666452591 passed Windows PE, Linux ELF, macOS Mach-O.
- iOS qualification 49666452604 passed.
- Review independently; do not merge without explicit approval.

Assemblage ELF remains blocked by Hugging Face HTTP 404 for pinned revision 75927b9d8627ec485e5a74022a0d41bfedcc05e7; expected index SHA-256 d85a5d51662908827a828b2267356754d896431904a439469006420372d9f4d6; HF_TOKEN was blank. Ask user to add a read-scoped HF_TOKEN or authorize another authenticated path. Do not change the revision or accept unverified bytes.

Cloud instance i-022093c0306a1e251 in ap-south-1 was last observed stopping, not confirmed stopped. No corpus rehash or benchmark was performed. Do not restart without cost review.

## Non-negotiable project rules

- Morrow is not the separate Reverse Forge project. Do not reuse unverified old AWS paths.
- Do not modify excluded/forked/private projects.
- Never execute acquired target binaries.
- Keep upstream binaries, compiled artifacts, generated fixtures, malformed/adversarial fixtures, live datasets, formal vectors and environment samples distinct.
- Unknown-license artifacts are not eligible for training/real-world qualification.
- No fine-tuning until vulnerability labels are adjudicated, negative controls exist and leakage-resistant splits are validated.
- Do not assign formal TRL from repo activity or CI alone.
- Do not merge, deploy, force-push, delete resources, restart/provision cloud infrastructure or incur paid services without explicit authorization.
- User expects real implementation and verification, not planning-only responses.
- After each meaningful checkpoint update STATE.json and NEXT_ACTIONS.md, append to EXECUTION_LOG.md, update DECISIONS.md for durable policy changes, and refresh this handoff.

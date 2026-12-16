# Morrow — Persistent Execution Handoff

**Snapshot:** 2026-12-16  
**Repository:** https://github.com/Midnight-Abyss/Morrow  
**Verified main SHA:** `0022fb16cf39a60c79e79dd8fbd93072e58bd0ad`  
**Latest merged engineering PRs:** #84 (BTF maps), #91 (CO-RE target-BTF resolver), #92 (CO-RE regression coverage)  
**Open PR:** #93 — test-only pointer-size expectation correction; CI pending at snapshot  
**Readiness:** early integrated prototype; not production-ready; no formal TRL assigned.

> This is a dated handoff, not a live status API. Refresh main, open PRs, Actions and artifacts before every new session.

## Mandatory startup

1. Confirm repository identity: `Midnight-Abyss/Morrow`; do not confuse it with Reverse Forge.
2. Read root `AGENTS.md` and this file.
3. Read all files in `docs/continuity/`, especially `STATE.json`, `NEXT_ACTIONS.md`, `DECISIONS.md`, `EXECUTION_LOG.md` and `SESSION_START_PROMPT.md`.
4. Refresh main SHA, open PRs, workflow runs, reviews, artifacts and changed files.
5. Recompute evidence counts from the typed evidence ledger and 45×10 manifest. Do not infer qualification from unit totals.
6. Continue the highest-priority unblocked task; inspect actual logs/artifacts before marking it complete.
7. At each substantial checkpoint update state, queue, both handoffs and append the execution log.

## Verified engineering state

- PR #84 adds static BTF DATASEC .maps -> VAR -> STRUCT extraction, __uint configuration values, __type key/value metadata, __array inner-map candidates and section bounds validation.
- PR #91 adds conservative structural-subset CO-RE resolution against a separately parsed target BTF: field offsets/sizes/existence/signedness, bitfield shifts, type IDs/existence/size/matches and enum values/existence.
- PR #92 adds regression coverage for field/type/enum/bitfield behavior.
- BTF graph and location metadata include bounded nodes/edges, STRUCT/UNION members/bitfields, INT/ARRAY/ENUM/ENUM64/FUNC/FUNC_PROTO/VAR/DATASEC, LOC_PARAM/LOC_PROTO/LOCSEC and canonical typedef/qualifier chains.
- CO-RE resolver reports `matching_mode=conservative_structural_subset`. It is not a complete libbpf/kernel implementation and does not establish kernel verifier equivalence.
- Pointer TYPE_SIZE requires explicit pointer width; bitfield left-shift requires explicit target byte order.

## Latest validation checkpoint

- Main CI run `49765920281` failed one test assertion across Python 3.10/3.11/3.12: the test expected `target_type_size_unavailable`; resolver correctly returned `target_pointer_size_required` for pointer TYPE_SIZE without an explicit pointer width.
- PR #93 changes only that test expectation. Head: `069ed3adcdb70723fa5e67f479d7b79b2bc621a9`. PR CI `49848966703` passed all required jobs: each Python version 2,048 passed, 19 skipped, 129 subtests; native builds, packaging, Rust/C, PE/ELF/Mach-O and Windows containment passed. Ground-truth `49848966568` passed; iOS `49848966514` remained in progress at Swift API integration. PR #93 remains open; no post-merge main validation.
- Ground-truth PR #93 run `49848966568` passed Linux ELF, macOS Mach-O and Windows PE.
- iOS PR #93 run `49848966514` was in progress at Simulator boot.
- Prior PR #83 full CI passed: 2,043 passed, 19 skipped and 129 subtests per Python version; native builds, PE/ELF/Mach-O, Windows containment and Rust/C passed. iOS and ground-truth workflows passed.
- Typed evidence ledger: 222 rows, 5/45 qualified. eBPF: six candidate rows, all unknown-license, one source family, zero eligible real-world and zero compiled-upstream samples. Three raw EM_BPF objects and ten generated fixtures remain separate evidence classes.
- Live alloy preview remains preview-only and is not imported into the typed manifest. Fine-tuning remains disabled. No vulnerability-positive/verified-negative adjudicated ground truth exists.

## Next actions

1. Complete iOS qualification for PR #93. Obtain explicit merge authorization, then verify merge and post-merge main CI.
2. Differentially validate CO-RE against pinned bpftool/libbpf oracles; expand ambiguous, truncated, anonymous, FWD, nested-array, enum, bitfield and relocation-kind cases.
3. Add bounded eBPF abstract-state analysis: register classes, pointer provenance, scalar ranges, stack initialization, packet/map bounds, helper clobbers and conservative CFG joins.
4. Resolve ELF symbols/relocations and construct BPF-to-BPF call graphs.
5. Acquire at least ten eligible licensed EM_BPF objects across three independent source families with immutable revisions, per-file SPDX and hashes.
6. Resolve Assemblage ELF token gate; implement symmetry-normalized alloy matching; measure reproducible performance without new cloud spend.
7. Define adjudicated vulnerability labels, independent oracles, negative controls and lineage-aware splits before fine-tuning.

## Evidence and safety rules

- Keep upstream binaries, compiled-upstream artifacts, generated fixtures, malformed fixtures, live datasets and environment samples separate.
- Unknown-license samples do not count as eligible real-world qualification or training.
- Parser agreement is not vulnerability ground truth.
- Never execute acquired targets or load them as modules; static parsing and bounded analysis only.
- Never weaken tests to obtain green CI.
- Do not merge, deploy, force-push, delete data or start billable infrastructure without explicit authorization.
- Do not infer TRL 8 or production readiness from feature counts, corpus size or CI alone.

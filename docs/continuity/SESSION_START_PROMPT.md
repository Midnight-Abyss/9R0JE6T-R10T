# Fresh Session Start Prompt — Morrow

Continue engineering work in `Midnight-Abyss/Morrow`. The user expects implementation, verification, and durable continuation records—not status-only planning.

## Verified checkpoint — 2026-12-16

- Main SHA: `67729cb0ec5153edcf5a0146c6429ae1df86bf5e`.
- PRs #67–#75 merged. No open PRs at the latest refresh.
- Typed evidence: 222 rows, 5/45 qualified; 45×10 aggregate: 533 domain-appropriate units.
- Live alloy preview run `49751035226` passed: 60 records, 60/60 oracles, 30 CC-BY-4.0 verified, 30 unknown-license, 20 structure records, three source families, 6/45 preview qualified. Artifact `16976743894`; no manifest import.
- Ground-truth run `49755527055` passed Linux ELF, macOS Mach-O and Windows PE.
- iOS run `49753452854` passed device/Simulator ARM64, simulator boot, XCFramework, Swift API integration and artifact upload. Main rerun `49755527183` was still running.
- Main CI run `49753452839` failed two BTF string tests on Python 3.10/3.11/3.12. Production root cause: escaped literal backslash text used instead of actual NUL byte in BTF string lookup and eBPF license parsing.
- PR #74 merged at `91dd7728938b279acc60ae00d4f7f585683a41cb`; it fixes both parser sites and adds a BTF string-offset regression test. PR CI `49755487805` and main push CI `49755527159` had all non-regression jobs green; full Python suites were still running. Refresh before acting.

## Highest-priority next actions

1. Poll PR #74 and post-merge main CI to completion. Require every platform, Python-version, native, containment, and Release Evidence & Provenance job.
2. Expand BTF type graph semantics and map definitions with strict bounds and bpftool differential checks.
3. Acquire at least ten licensed EM_BPF upstream binaries across three independent source families; verify source-file SPDX, immutable revisions, build recipe, binary hashes, and readelf/llvm-objdump/bpftool agreement.
4. Resolve Assemblage ELF `HF_TOKEN` without changing the pinned source revision/hash.
5. Implement spglib-backed alloy structural identity, not just provider-specific exact hashes.
6. Build reproducible 1/2/4 worker performance baselines; no benchmark measured yet. Do not incur cloud costs without explicit review.
7. Define adjudicated vulnerability labels, independent positive/negative oracles, negative controls, and lineage-aware splits before fine-tuning.

## Non-negotiable rules

- Morrow is not Reverse Forge. Do not reuse old checkout paths without verifying repository identity.
- Do not modify excluded, forked or private projects.
- Never execute acquired target binaries or load them as modules; static parsing only.
- Keep evidence classes distinct; fixtures do not count as upstream samples.
- Unknown-license samples are excluded from eligible real-world qualification and training.
- Parser agreement is not vulnerability ground truth.
- Do not claim TRL 8 or production readiness from feature counts, sample totals or CI alone.
- Do not merge, deploy, force-push, delete data, or start billable cloud resources without explicit authorization.
- At every substantial checkpoint update `STATE.json`, `NEXT_ACTIONS.md`, both continuation handoffs and append `EXECUTION_LOG.md`; update `DECISIONS.md` only for durable policy changes.

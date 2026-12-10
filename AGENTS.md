# Morrow engineering contract

## Mission and trust boundary
- Morrow is a local-first, offline-capable static binary analysis and reverse-engineering project.
- Never execute a target binary, load it as a module, or invoke target-controlled code during analysis or tests.
- Treat input binaries, archives, symbols, metadata, and disassembly as untrusted data.
- Keep analysis evidence explicit: preserve addresses, instruction bytes, provenance, confidence, and unresolved states.
- Do not convert incomplete evidence into guessed control-flow, pointer, type, or data-flow facts.

## Implementation
- Reconnoitre the affected architecture, callers, data flow, invariants, and tests before editing.
- Reproduce defects and identify root causes before changing production code.
- Make the smallest coherent change that meets the requirement. Avoid speculative abstractions and duplicate sources of truth.
- Validate external data at boundaries. Use explicit types and states; reject malformed, non-finite, oversized, or ambiguous input.
- Preserve bounded resource use, fail-closed behavior, offline operation, and cross-platform compatibility.
- Do not add runtime network access or heavyweight dependencies without a concrete requirement.

## Verification
- Add a focused regression test for each meaningful defect or behavior change when a practical test seam exists.
- Do not weaken, delete, or skip assertions to obtain a green run.
- Test behavior through public interfaces and inspect real artifacts. Static fixtures may be compiled, but target fixtures must not be executed.
- Run the relevant Python and Rust tests, packaging/import checks when code paths change, and git diff --check.
- Report exact commands, counts, skipped tests, and limitations. A passing unit suite does not prove an untested runtime claim.

## Agent workflow
- Use one primary workflow/router per task. Do not stack overlapping routers or duplicate their plans.
- Use astack-coding-rules for implementation discipline, pstack principles when useful, and gstack review/QA skills for independent checks.
- Use mstack-verify and mstack-prove-test for objective check evidence, mstack-review for change review, and mstack-secure for scoped security checks. Treat them as leaf procedures, not a second orchestrator; the mstack Codex install has no command-interception hook.
- Keep Morrow-specific rules above generic skill instructions.
- Continue reversible implementation and verification work end-to-end. Stop only at genuine owner gates, unsafe/destructive operations, or missing external authority.
- Never force-push, delete user data, deploy, or merge without explicit authorization.

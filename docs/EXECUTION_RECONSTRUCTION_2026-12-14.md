# Morrow execution reconstruction — 2026-12-14

**Baseline:** source-code checkpoint `913453f077c13236d622b199a049e934c44fa6e7`; documentation synchronized on `main` through `1563c37141f1533a22da7d7d85d444f6f69f5c60`  
**Repository:** https://github.com/Midnight-Abyss/Morrow  
**Execution policy:** direct-to-main; no hanging PRs; priority-first, easiest-to-hardest within priority, dependency-aware and non-linear.  
**Scope constraint:** implement dependable, testable capabilities only. Do not introduce experimental features, speculative engines, or feature-flagged research prototypes into this execution phase.

## 0. Live reconciliation — 2026-12-14

### Live continuation — post-qualification checkpoint

The prior source checkpoint `30341716bd2a68764b0db47acbeb68c330264719` completed the hosted qualification matrix:

- [Morrow CI run 49234031276](https://github.com/Midnight-Abyss/Morrow/actions/runs/49234031276): 16/16 jobs successful, including full Python regression on 3.10, 3.11 and 3.12, Rust/C native verification, package isolation, cross-platform native builds, binary qualification and Windows worker containment.
- [Ground-truth run 49234031219](https://github.com/Midnight-Abyss/Morrow/actions/runs/49234031219): 3/3 platform corpus jobs successful (ELF, PE, Mach-O).
- [iOS qualification run 49234031211](https://github.com/Midnight-Abyss/Morrow/actions/runs/49234031211): 1/1 ARM64 device/simulator job successful.

After that green checkpoint, the API trust-boundary queue identified a shared-project-state isolation defect: the GUI stored the active project on the handler class, allowing authenticated requests from different users to share mutable project annotations. The remediation now:

- Keys project workspaces by `(tenant_id, uid, target_sha256)`.
- Requires a verified principal with non-empty tenant and user identifiers before binding project state.
- Keeps the active project on the individual request handler rather than a class-level mutable pointer.
- Binds project state and C-header export to a validated target; function, bridge and whole-target analysis use the same principal-scoped project context.
- Stores imported projects under the same principal/tenant/target key.

Relevant commits:
- [6509875 — isolate GUI project state](https://github.com/Midnight-Abyss/Morrow/commit/65098754707c9d63d3c0bce236d08b3a3e5492b4)
- [0c0ee3f — require complete verified project identity](https://github.com/Midnight-Abyss/Morrow/commit/0c0ee3f1d544390a40893be48cd329bf9670f667)
- [97db459 — test user, tenant, target and unauthenticated isolation](https://github.com/Midnight-Abyss/Morrow/commit/97db459f8e7c67cb5995a4102dda4032a661a1ee)
- [fc446f7 — reconcile the API route audit](https://github.com/Midnight-Abyss/Morrow/commit/fc446f7e89f2cf8cb3c62645400a08df06eee20a)

**Validation boundary:** the 16 + 3 + 1 hosted successes above belong to commit `3034171`, before the project-isolation changes. The incremental project-isolation regression is committed, but no hosted run has yet been observed for the newer commits. Do not carry the earlier green status forward as proof of the new changes.

### Updated execution-map estimates

| Measure | Estimate | Evidence state |
|---|---:|---|
| Overall implementation maturity | **77%** | Engineering estimate; core feature and runtime work substantial, assurance and integration gaps remain |
| Hosted qualification at prior checkpoint | **100%** | 20/20 jobs passed on `3034171`; not yet rerun on project-isolation commits |
| API trust-boundary implementation | **58%** | Principal/tenant/target project isolation added; route-level budgets, path races, cancellation and error redaction remain |
| Natural-language intent compilation | **58%** | Native compiler and phrase corpus exist; held-out corpus and typed dependency DAG remain |
| Learning/recovery loop | **45%** | Evidence provenance, deterministic replay and safe bounded recovery still need closure |
| Documentation consistency | **85%** | Execution map and route audit reconciled; final code audit is deliberately deferred until map phases close |

Percentages are engineering estimates, not test coverage or certification claims.


## 0. Final execution-map closure — 2026-12-14

### Accepted code checkpoint

- **Branch:** `main`
- **Code checkpoint:** `155d25faeda52816bf4bfa5387c7a90d9ae0a301`
- **Execution map:** closed for this planned wave. This does not mean the product or security audit is complete.
- **Next workstream:** full-scale source audit, beginning after the map's hosted qualification gates passed.

### Final hosted proof

All workflows for code checkpoint `155d25faeda52816bf4bfa5387c7a90d9ae0a301` completed successfully:

- [Morrow CI — Phase 4.1 Hardened Pipeline, run 49240618174](https://github.com/Midnight-Abyss/Morrow/actions/runs/49240618174): **16/16 jobs successful**.
  - Python 3.10, 3.11 and 3.12 full regression: each **1,295 passed, 6 skipped, 124 subtests passed**, with 1 warning.
  - Rust/C native verification: **38 passed, 0 failed**; formatting/Clippy/native checks passed.
  - Wheel and source distribution installation verified on Python 3.10, 3.11 and 3.12.
  - Native builds passed for Linux x86-64, Windows x86-64, macOS x86-64 and macOS ARM64.
  - Real host-binary qualification passed for ELF, PE and Mach-O.
  - Windows worker-containment qualification and release evidence/provenance passed.
- [Ground-truth corpus, run 49240618082](https://github.com/Midnight-Abyss/Morrow/actions/runs/49240618082): **3/3** platform corpus jobs passed (ELF, PE, Mach-O).
- [iOS native qualification, run 49240618110](https://github.com/Midnight-Abyss/Morrow/actions/runs/49240618110): **1/1** ARM64 device/simulator job passed.

These are hosted CI results for this exact commit, not a claim of exhaustive correctness or security certification.

### Work completed in this execution map

- GUI project state is scoped by tenant, user and target digest; request-local active-project state replaced the unsafe class-level pointer.
- Protected GET routes have default-deny authentication coverage; legacy mutation GET stubs are checked for 405 behavior; an AST route inventory guard detects route drift.
- Rust natural-language intent compilation gained contrastive negation boundaries, objective phrase corpus tests, safer objective negation scoping, resource-budget parsing and separate treatment of dynamic execution and artifact modification.
- Python capability integration accepts the explicit `SAFE_IN_PROCESS` review state and retains fail-closed handling for unreviewed capabilities.
- General reconnaissance fallback remains conservative without converting every unresolved note into forced operator clarification.
- Plural and abbreviated vulnerability-research language is recognized.

### Final execution-map estimates

| Measure | Completion | Evidence state |
|---|---:|---|
| Execution-map implementation tasks | **100%** | All tasks selected for this wave implemented or explicitly deferred below |
| Hosted qualification for checkpoint | **100%** | 20/20 jobs across CI, ground truth and iOS passed |
| API trust-boundary map tasks | **100%** | Inventory, default-deny regression and identified project isolation fix complete; deeper route audit moved to full audit |
| NLP compiler map tasks | **100%** | Selected grammar/resource/HIL integration tasks complete; broader formal grammar and held-out corpus are audit/backlog items |
| Documentation checkpoint synchronization | **100%** | This checkpoint and route audit updated after hosted validation |

Percentages describe completion of the bounded execution map, not total codebase maturity, test coverage, or security assurance. The full audit may reopen and reclassify items.

### Explicitly deferred to the full-scale code audit

- Route-by-route BOLA/object ownership, path traversal, symlink/hard-link/race handling, resource budgets, cancellation and error redaction.
- Rust unsafe/FFI contracts, panic boundaries, pointer/length validation and ABI ownership.
- Worker containment differences by host and descendant process cleanup.
- Persistence transaction integrity, replay/corruption recovery and cross-tenant boundaries.
- Learning-store provenance, poisoning resistance and deterministic replay.
- Parser robustness, malformed binary behavior, memory/CPU complexity and fuzzing gaps.
- Supply-chain pinning, build reproducibility, release artifact verification and secret leakage.
- Dead, orphaned, shadowed or misleading capability registrations and scrapped/deferred implementation ideas.

The full-scale audit is a separate workstream and is **not** included in the 100% execution-map figure.

## Historical checkpoints

 Earlier checkpoint notes below are retained as historical evidence where useful; stale status statements are superseded by this section.

### Current repository state

- Branch: `main`
- Latest main HEAD at this documentation snapshot: `1563c37141f1533a22da7d7d85d444f6f69f5c60` (documentation reconciliation). The source-code checkpoint under validation is `913453f077c13236d622b199a049e934c44fa6e7`.
- The previous documented checkpoint `a6cb59138adc7e732459b50e9a0c58491404bcf4` is 136 commits behind `f5833d869c8c94e90c5a5e5fc9d0175a88d4e463), followed by two compatibility-fix commits.
- No open pull requests were present during reconciliation. The two compatibility fixes were committed directly to `main`.
- Latest documentation commit: [1563c37 — update feature gap map](https://github.com/Midnight-Abyss/Morrow/commit/1563c37141f1533a22da7d7d85d444f6f69f5c60). Latest source fix: [913453f — keep legacy deliverable generation compatible with older specs](https://github.com/Midnight-Abyss/Morrow/commit/913453f077c13236d622b199a049e934c44fa6e7).
- The current workflow state is dynamic because documentation reconciliation commits superseded the source push while workflows were running. Check the live [main CI](https://github.com/Midnight-Abyss/Morrow/actions/workflows/ci.yml), [ground-truth](https://github.com/Midnight-Abyss/Morrow/actions/workflows/ground_truth_corpus.yml), and [iOS qualification](https://github.com/Midnight-Abyss/Morrow/actions/workflows/ios-native.yml) pages for the latest run on HEAD.

### Current estimates

These are engineering estimates, not test-derived percentages. They should be recalculated after the current hosted matrix completes.

| Measure | Current estimate | Proof state |
|---|---:|---|
| Overall implementation maturity | **75%** | Major runtime, static-analysis, native and local-learning foundations exist; semantic depth and product integration remain |
| Proof/validation closure | **65%** | Previous full regression exposed four compatibility failures in all three Python versions; fixes are committed and revalidation is running |
| Runtime integrity/recovery | **82%** | Journaling, checkpoint binding, safe replay, cancellation and worker isolation exist; OS containment remains host-dependent |
| Core static analysis | **76%** | ELF/PE/Mach-O, CFG, data-flow, VSA, taint and evidence graph are substantial; loader, heap and architecture gaps remain |
| Natural-language intent compilation | **62%** | Rust typed compiler and bridge are integrated; grammar coverage, source-span provenance, richer slots and held-out corpus remain |
| Legacy GUI/API assurance | **60%** | Default-deny read authentication and critical route controls exist; full 41-path authorization/resource audit remains open |
| Documentation consistency | **78%** | Core execution map and gap documents exist; older phase/capability records still require reconciliation |

### Current CI regression and remediation

The last completed main CI run before the current fixes failed in the full Python regression step on Python 3.10, 3.11 and 3.12. Each matrix leg reported **1,276 passed, 4 failed, 6 skipped and 84 subtests passed**.

All four failures shared one cause: legacy test fixtures construct `state.spec` as a `SimpleNamespace` without the newly optional `compiled_intent` field. `_read_stage_prefix()` accessed that field directly while applying optional compiled input budgets.

- [2486f37](https://github.com/Midnight-Abyss/Morrow/commit/2486f374844c3d4d9a390d07215595af2d34123d) changed the prefix reader to use a safe empty-metadata default.
- [913453f](https://github.com/Midnight-Abyss/Morrow/commit/913453f077c13236d622b199a049e934c44fa6e7) applied the same compatibility behavior to stage-9 output-budget handling.
- The existing four regressions exercise the affected prefix/validation paths. The latest CI, ground-truth and iOS workflows are in progress; do not mark the fix validated until the final run results are green.

The earlier run's dedicated trust-boundary, authentication, scope-ledger, HIL, differential-analysis and native ABI steps passed. The failures occurred in the full regression suite, not those dedicated security gates.

### Rust-first natural-language compiler — actual state

The earlier Python-authoritative/shadow-only description is obsolete.

- `rust_core/src/natural_language_compiler.rs` is the native compiler. Its typed plan uses schema version 2.
- The compiler bounds input to 4,096 bytes, 512 tokens and 32 clauses.
- Implemented behavior includes deterministic whitespace/case normalization, token-boundary phrase matching, multi-objective conjunctions, alternatives and clarification flags, basic negation handling, target-path extraction, PE/ELF/Mach-O/WASM format hints, x86/x64/ARM64/MIPS architecture hints, evidence requests, and time/iteration budget parsing with hard ceilings.
- Static-only intent takes precedence over dynamic requests. Explicit dynamic verbs set HIL requirements. Static data-flow tracing alone does not request runtime execution.
- The compiler emits a typed JSON plan through `rf_rust_intent_compile`; it does not emit shell/source code or execute capabilities.
- `IntentCompiler` calls Rust first whenever the native compiler is available. An invalid native plan fails closed. The Python keyword classifier is retained only as a compatibility fallback when the native compiler is unavailable.
- Capability selection is still a bounded list of registry IDs, not a complete dependency-edge DAG. Target canonicalization, scope authorization and dispatch remain separate gates.

Remaining NLP gaps: formal/compositional grammar beyond the current phrase-and-clause parser; source-span provenance; robust conditional and scope clauses; explicit output-format/priority slots; full parsing of input/output/capability budgets; typed dependency edges; contradiction resolution beyond current ambiguity flags; a versioned held-out paraphrase/adversarial corpus; and objective/slot/safety metrics.

### Current API surface and trust-boundary status

The full source-derived endpoint inventory and route-by-route assessment queue are maintained in [GUI_API_ROUTE_AUDIT.md](GUI_API_ROUTE_AUDIT.md). This document separates shared ingress controls from route-local controls and explicitly marks unresolved object-ownership/resource questions.

The current source inventory in `reverse_forge/gui_server.py` is **41 unique API paths plus the root page**. The handler contains 11 POST branches and 34 GET branches; the branch totals include repeated paths across methods. Four legacy GET operations (pipeline, cloud sync, force-exec and debugger) are rejection stubs returning 405; the state-changing operations are POST-only.

Verified source controls include:

- Trusted-origin checks on GET and POST requests.
- Default-deny authentication for API reads, with only `/api/status` and `/api/capabilities` public.
- Verified bearer authentication and role checks on sensitive control/write routes.
- Investigation and job owner/tenant binding, with exact ownership checks for job status and investigation status.
- POST-only handling for pipeline, cloud sync, force-exec and debugger control.
- Request-body ceilings, including 64 KiB for control requests and a 32 MiB upload ceiling.
- Signed, target-bound HIL authorization for force-exec and artifact mutation paths.

This is source and regression-test evidence, not proof that every deployment is correctly configured or that every route has a complete resource contract. Remaining audit work: route-by-route object ownership, path canonicalization and symlink behavior, per-route input schemas, concurrency admission, CPU/wall-time budgets, cancellation, output redaction, error behavior, security headers/CSP, origin edge cases, and method/response contract parity. The standalone Rust HTTP server remains loopback-only and unauthenticated; origin validation is not authentication.

## 1. Status and measurement model

The following percentages are engineering estimates, not repository-generated metrics. They measure progress toward the stated product goal: an offline-first, locally operated reverse-engineering system with bounded autonomous static investigation, explainable evidence, and safe local learning.

| Measure | Estimate | Interpretation |
|---|---:|---|
| Overall implementation maturity | **72%** | Major analysis, orchestration, persistence, native isolation and cross-platform foundations exist; specialist depth and full product integration remain |
| Proof/validation closure | **68%** | Latest hosted main CI, iOS native qualification and ground-truth corpus workflows pass; universal correctness, broader oracle coverage and endpoint security tests remain |
| Runtime integrity/recovery | **82%** | Durable journal, hash-chained events, checkpoint binding, safe replay classification, cancellation and worker isolation exist; hard guarantees remain platform/adapter dependent |
| Core static analysis | **76%** | ELF/PE/Mach-O, CFG, dataflow, VSA, taint and evidence graph are substantial; architecture and semantic gaps remain |
| Natural-language intent compilation | **30%** | A deterministic keyword classifier and specification compiler exist; full grammar, compositional intent and reliable typed plan compilation do not |
| API/GUI integration assurance | **45%** | Many legacy routes exist, but current route inventory, method semantics, authentication, resource limits and controller parity need systematic qualification |
| Documentation consistency | **75%** | Feature map and rolling roadmap are detailed; older capability/architecture documents and endpoint inventories contain stale claims or naming |

Do not interpret passing CI as 100% proof closure. The three latest workflows prove that their configured jobs passed on the current commit; they do not prove every route, format, architecture, adapter, or hostile-input condition.

## 2. Verified repository checkpoint

- Branch: `main`
- HEAD: `a6cb59138adc7e732459b50e9a0c58491404bcf4`
- Latest commit: `Add range-backed dossier CLI verification gate`
- Latest hosted workflows: main CI run 345, iOS native qualification run 206, ground-truth corpus run 199 — all successful.
- Open pull requests: none.
- Latest increment: standalone dossier CLI uses a verified disk-backed snapshot, bounded range reads, explicit coverage and collection ceilings.
- Recent increments also include native adapter worker isolation, Windows Job Object qualification and temporary-scratch growth monitoring, range-backed PE/Mach-O/ELF identification, range-only function indexing, and fact-composed dossier generation.

## 3. Execution map

### P0 — Security, correctness, recoverability and bounded execution

1. **API endpoint security and method audit** — Medium; next active slice.
   - Inventory every HTTP method/path and the exact handler.
   - Verify authentication, authorization, tenant/scope binding, CSRF/origin handling, input schema, path canonicalization, request-size limits, work budgets, cancellation and audit provenance.
   - Resolve side-effecting GET handlers and unauthenticated investigation/job access.
   - Add positive, negative, unauthenticated, cross-tenant, malformed-input, oversized-input and replay tests.
2. **Controller/API/GUI state parity** — Medium–Hard.
   - Make status, partial, blocked, uncertain, cancelled, failed and resumable states consistent.
   - Ensure API-triggered work uses the same bounded controller and capability manifest as CLI execution.
3. **Remaining resource and snapshot gaps** — Hard.
   - Continue range/stream migration in specialist engines.
   - Qualify cgroup delegation and Windows/macOS worker failure paths.
   - Preserve the explicit limitation that source-to-private-snapshot creation still copies the complete input.
   - Do not claim filesystem-wide Windows quotas or a complete hostile-code sandbox.

### P1 — Analytical correctness and reverse-engineering depth

1. Mach-O chained fixups, lazy/threaded bind and loader-dependent uncertainty.
2. PE relocation-to-operand and pointer-table correlation.
3. Cross-format pointer/jump-table reconstruction and target-set oracle checks.
4. Tail-call, indirect jump/call, unwind and exception-edge recovery.
5. Heap lifetime, escaped-pointer identity and interprocedural alias summaries.
6. AArch64 decoder/lifter/ABI differential qualification.

### P2 — Natural language to typed investigation plan

Promote NLP from a keyword convenience layer into a core, deterministic compiler. The deliverable is **natural grammar → typed intent representation → bounded investigation plan**, not arbitrary natural-language-to-shell/code execution.

Required stages:

1. Input normalization: Unicode normalization, whitespace normalization, punctuation handling, safe length limits and preserved raw text.
2. Lexical analysis: word boundaries, multiword phrases, quoted literals, file/path references, architecture/format identifiers, API names and explicit constraints.
3. Grammar and composition: objective, target, scope, constraints, evidence request, output format, priority and budget clauses; conjunction, alternatives, negation and conditional phrases.
4. Typed intermediate representation (IR): explicit objective nodes, target selectors, evidence requirements, constraints, ambiguity and provenance. Preserve source spans so every compiled field can be explained.
5. Semantic analysis: validate objective compatibility, detect contradictory constraints, distinguish analysis verbs from execution verbs, and ask for clarification or mark ambiguity rather than silently guessing.
6. Plan lowering: compile the typed IR into a bounded capability DAG using the existing registry; validate dependencies, static-only policy, resource budgets and unsupported operations before dispatch.
7. Explainability: return normalized intent, parse tree/IR, selected capabilities, rejected capabilities, assumptions, unresolved slots and reasons.
8. Regression corpus: paraphrases, grammar variants, typos, negation, conjunctions, adversarial/prompt-injection text, ambiguous phrases, conflicting requests and unsupported objectives. Score exact objective accuracy, slot accuracy, safety false-allow rate and plan validity.
9. Native parity: Rust is authoritative for intent compilation whenever the native compiler is available; Python is a compatibility fallback only when native compilation is unavailable. Never let compiler output authorize an operation.

Current implementation evidence and limitations:
- `reverse_forge/intent_engine.py` has nine objective enum values (eight keyword maps plus GENERAL_RECON fallback).
- Classification uses substring keyword scoring; multiword matches receive more weight than single tokens.
- It does not implement a formal grammar, token boundaries, negation, clause composition, slot extraction or ambiguity resolution.
- Dynamic/HIL flags are inferred from keyword presence. For example, `trace` appears in data-flow language and also triggers the dynamic-intent check. This conflates static trace analysis with live execution intent.
- Format assumptions default to a standard PE/ELF executable even when the format is unknown; assumptions must be explicit and non-authoritative.
- Rust is the default authority for new production capabilities and for intent compilation when the native library is available. Python remains compatibility/orchestration glue during migration.

Acceptance gate:
- Versioned grammar and IR schema.
- Deterministic parser output for the same input.
- No shell, Python, JavaScript, or arbitrary source-code generation.
- Every plan node maps to a registered capability and carries limits, provenance and policy.
- Negation and static-only language cannot accidentally request dynamic execution.
- Ambiguous or contradictory intent is surfaced, not silently resolved.
- Held-out natural-language corpus passes declared accuracy and safety thresholds before release.

### P3 — Evidence quality and local improvement

1. Expand source-family-labelled ground truth and oracle coverage.
2. Calibrate confidence and evidence quality for CFG, VSA, taint, function recovery and types.
3. Complete learning promotion/rollback/drift/poisoning controls.
4. Evaluate strategy selection on held-out binaries and report measurable improvement.
5. Keep the local SQLite learning ledger advisory; it must never promote hypotheses into facts.

### P4 — Product usability and release

1. Unified evidence workbench backed by the current controller.
2. CLI/API status, inspect, resume and diagnostics parity.
3. Clean offline installation and release qualification on Linux, Windows and macOS.
4. Documentation generated or checked against current command/route/capability inventories.

## 4. HTTP endpoint inventory and assessment queue

The live route inventory is summarized in section 0. The old per-route observations from the first audit are retained in Git history; they must not be treated as current findings without rechecking the latest handler.

### P0 — Finish trust-boundary closure

| Route group | Existing control evidence | Remaining validation |
|---|---|---|
| `/api/investigate/compile`, `/api/investigate/start`, `/api/investigate/approve` | Verified bearer principal; start requires analyst/lead role; tenant/owner binding; HIL approval gate | Schema fuzzing, request budgets, replay/duplicate submission, owner-bound approval, cancellation |
| `/api/jobs`, `/api/investigate/status` | Verified principal and owner/tenant checks | Cross-user/cross-tenant regression for every lookup path; output redaction and pagination/size limits |
| `/api/pipeline`, `/api/cloud/sync`, `/api/force-exec`, `/api/debug` | Mutations are POST-only; old GET routes return 405; sensitive operations require auth/RBAC; force-exec retains signed target-bound HIL grant | Replay/idempotency, concurrent execution, cancellation, audit provenance and target identity revalidation |
| Target/project read endpoints | Default-deny verified authentication for API reads except public status/capabilities | Per-route object ownership, path/symlink tests, output-size limits, error redaction and CPU/wall budgets |
| Upload/import/annotate/patch endpoints | Verified authentication/RBAC, path validation and authorization checks on sensitive mutations | Multipart/body fuzzing, transaction atomicity, approval binding, file growth and audit completeness |

### P1 — Resource and contract qualification

- Generate a machine-readable route manifest from the handler source, including method, path, handler, authentication policy, authorization policy, body schema, resource limits and side effects.
- Add a table-driven integration test for every route: unauthenticated, malformed, oversized, unauthorized, cross-tenant, valid owner and cancellation cases as applicable.
- Verify that API-triggered investigations use the same bounded controller, registry and policy contract as CLI execution.
- Verify that no read endpoint leaks host paths, bearer material, tenant metadata or another user's analysis state.
- Keep 405 behavior for legacy state-changing GET routes and test that it remains side-effect free.

### P2 — Operational and browser surface

- Review status/capability metadata for information disclosure and truthful runtime state.
- Validate CSP, security headers, origin parsing and browser credential lifetime.
- Confirm that GUI status, partial, blocked, uncertain, cancelled, failed and resumable states match controller semantics.
- Keep the standalone Rust server loopback-only until authentication and authorization are implemented and independently tested.

Apply OWASP ASVS access-control/input-validation requirements, OWASP API Security Top 10 BOLA and unrestricted-resource-consumption controls, and NIST SSDF evidence practices. A missing route-local check is a review lead, not a vulnerability finding, until shared middleware and deployment context are inspected.

## 5. Recovered deferred, rejected and repaired work

These entries are reconstructed from prior execution notes and current repository documentation. “Scrapped” is not used unless there is evidence of an explicit permanent rejection.

| Idea / increment | Why it stopped or changed | Current disposition | Plan |
|---|---|---|---|
| Phase Q universal/fat Mach-O parser | Parser gap blocked phase completion | Fixed in commit `a949bc6`; slice analysis passed | Keep regression coverage; no reimplementation |
| Phase R PE export parsing | Windows corpus exposed 16-bit vs 32-bit version-field parsing defect | Fixed; hosted checks passed | Retain Windows corpus regression |
| Phase S dumpbin `@ILT` alias parsing | Differential validator could not parse alias form | Fixed with regression | Retain oracle regression |
| VSA jump-table speculative defaults | Unsound defaults could turn unknown values into targets | Removed; unknown loads/index registers stay unresolved | Preserve fail-closed unknown semantics |
| Reuse old pointer/stack modules as general alias analysis | Evidence semantics were insufficient for general alias claims | Rejected; dedicated CFG-aware memory reaching-definitions engine added | Keep the dedicated engine; heap/escaped-pointer summaries remain open |
| Return-value propagation | Prior evidence was insufficient | Deferred, not deleted | Revisit only with ABI/call-site/return-site ground truth |
| Durable resume/checkpoint patch | Initially unverified during earlier execution | Later replaced/extended by journal, hash chain, schema binding, safe replay and reconciliation | Continue crash/restart matrix; do not claim exactly-once execution |
| Stop investigation on first command failure | Prevented useful independent evidence collection | Replaced by failure quarantine, dependency blocking and bounded failure budget | Keep partial-result semantics |
| Strict Windows filesystem-wide quotas | Host does not provide the current implementation with a kernel-enforced volume quota | Not implemented; temp-directory growth guard is best-effort | Do not market as hard filesystem containment |
| Eliminate complete source-to-snapshot copy | Requires stronger platform snapshot/locking primitive | Open, high difficulty | Keep in long-range P0; do not weaken immutable target identity |
| Make dynamic execution part of unified autonomous controller | Conflicts with static-only default and authorization boundary | Explicit non-goal; dynamic intent remains policy-blocked in unified controller | Do not reintroduce |
| Full Ghidra/IDA/Rizin dependency | Would compromise offline operation and portability | Optional adapters only | Keep core analysis independent of external products |

The historical Phase Q/R/S incidents were repaired work, not abandoned product ideas. The older return-propagation and alias-analysis decisions remain legitimate backlog items only where new evidence can support them.

## 6. Next execution phase — regression closure, NLP qualification and API assurance

This is a correctness and integration phase, not an experimental research phase.

**Workstream A — Close the current regression**
1. Wait for the current Python 3.10/3.11/3.12, Rust/C, binary-format, ground-truth and iOS workflows.
2. If any failure remains, retrieve the exact job log, reproduce the smallest failing test, fix the implementation rather than relaxing the assertion, and rerun the complete relevant matrix.
3. Confirm both legacy-spec compatibility paths: bounded-prefix input-budget lookup and stage-9 output-budget lookup.
4. Record the final commit SHA and exact workflow conclusions in this document.

**Workstream B — Finish the API route assurance**
1. Generate the machine-readable method/path/handler manifest from current source.
2. Map every route to authentication, authorization, owner/tenant, target scope, request schema, size/concurrency/work budget, cancellation and audit behavior.
3. Add table-driven positive and negative integration tests across all 41 unique API paths.
4. Verify that old state-changing GET routes remain 405-only.
5. Close the remaining path/symlink, object-ownership, resource-exhaustion, error-redaction and response-contract gaps.

**Workstream C — Qualify the Rust grammar compiler**
1. Freeze the schema-v2 contract and publish a versioned corpus.
2. Add paraphrase, typo, negation, conjunction, alternatives, conditional, conflicting-budget, path-with-spaces, Unicode, quoted-literal and adversarial/prompt-injection cases.
3. Add missing typed slots and source-span provenance without turning the parser into an arbitrary code generator.
4. Lower the typed plan into a dependency-aware capability DAG only after registry and policy validation.
5. Measure objective accuracy, slot accuracy, ambiguity precision/recall, plan validity and safety false-allow rate on held-out inputs.
6. Keep Python only as a compatibility fallback; never let classifier output independently authorize dispatch.

**Workstream D — Continue independent high-value analysis slices**
- Specialist range/stream contracts where exact reads, cancellation and coverage can be proven.
- Mach-O chained fixups and lazy/threaded binding.
- PE relocation-to-operand and pointer-table correlation.
- Tail-call, indirect jump/call, unwind and exception-edge recovery.
- Heap lifetime, escaped-pointer identity and conservative interprocedural alias summaries.
- AArch64 decoder/lifter/ABI differential qualification.

**Non-linear scheduling rule:** ship an independent slice as soon as its contract and tests are complete. Do not wait for unrelated hard items, but do not merge a dependent slice while its prerequisite is failing. Do not introduce speculative features or weaken evidence semantics to make a test pass.

## 7. Proof checklist for phase closure

- [ ] Route inventory and method semantics checked against source.
- [ ] Authentication, authorization, tenant and object ownership verified.
- [ ] Unauthenticated and cross-tenant regression tests pass.
- [ ] Side-effecting GET routes corrected or explicitly justified.
- [ ] Request/resource exhaustion tests pass.
- [ ] Intent grammar and IR schema versioned.
- [ ] Negation, ambiguity, conjunction and conflicting-constraint tests pass.
- [ ] Static-only policy cannot be bypassed by natural-language phrasing.
- [ ] Rust compiler objective/slot accuracy, plan validity and safety false-allow metrics measured on a held-out corpus.
- [ ] Full local test suite, native qualification and all hosted workflows pass.
- [ ] README, feature map, capability matrix and roadmap agree with observed implementation.

## 8. Evidence references

- Latest reconciled commit: https://github.com/Midnight-Abyss/Morrow/commit/913453f077c13236d622b199a049e934c44fa6e7
- Main CI (current run): https://github.com/Midnight-Abyss/Morrow/actions/runs/49232418219
- iOS qualification (current run): https://github.com/Midnight-Abyss/Morrow/actions/runs/49232418245
- Ground-truth corpus (current run): https://github.com/Midnight-Abyss/Morrow/actions/runs/49232418204
- Feature gap map: https://github.com/Midnight-Abyss/Morrow/blob/main/docs/FEATURE_GAP_MAP.md
- Rolling roadmap: https://github.com/Midnight-Abyss/Morrow/blob/main/docs/ROADMAP_NEXT_WAVE.md


## 9. Implementation checkpoint — Rust-first NLP and local API hardening

**Implementation status:** committed to `main`; hosted qualification pending. This is an implemented increment, not a claim that the complete 42-route legacy GUI API audit is closed.

### Rust-first compiler

- Added `rust_core/src/natural_language_compiler.rs`: bounded (4 KiB / 512 tokens / 32 clauses) deterministic tokenizer and grammar-to-typed-plan compiler.
- Supports objective phrases, conjunctions, alternatives, negated objectives, static-only constraints, explicit dynamic-execution verbs, ambiguity reporting and clarification requirements.
- Static data-flow tracing no longer implies dynamic execution. Crash triage and suspicious-behavior analysis are static by default; runtime actions require explicit dynamic language and HIL policy.
- Compiled capability nodes now use IDs from the existing Morrow capability registry.
- Added `rf_rust_intent_compile` C ABI and isolated-worker bridge. The existing Python `IntentCompiler` calls Rust first when the native library is available; the legacy Python classifier remains a compatibility fallback until native deployment coverage is complete.
- The investigation workflow refuses to start an alternative-intent plan until the operator resolves the choice.
- No arbitrary source code, shell commands, or capability execution is generated by the compiler.

### Rust local HTTP server hardening

- Added `POST /api/intent/compile` with `text/plain`, explicit `Content-Length`, UTF-8 validation and a 4 KiB body limit. GET is rejected with 405.
- Compute-intensive `/api/visor` and `/api/pipeline` routes now require POST.
- Localhost Origin checks no longer accept prefix lookalikes such as `localhost.attacker.test`; userinfo and non-HTTP schemes are rejected.
- Path traversal and dot-segment paths are rejected.
- Target files are opened once and read through a 16 MiB bounded handle, reducing file-growth/TOCTOU exposure.
- Standalone Rust cloud status no longer advertises a fabricated connected Firebase project.

**Deployment limitation:** the standalone Rust server binds to loopback and has no user authentication or tenant authorization. Origin validation is not authentication. Keep it bound to localhost; do not expose it to a LAN or public interface. This hardening does not close the separate legacy Python GUI's 42-route trust-boundary backlog.

### New regression coverage

- Rust compiler tests: static trace vs dynamic execution, explicit HIL, static-only precedence, token boundaries, conjunctions, alternatives, negation, input bounds and JSON escaping.
- Rust HTTP tests: origin lookalikes, invalid origins, POST-only intent compile, body limits, POST-only compute-heavy routes and traversal rejection.
- Python bridge tests: Rust compiler ABI binding, plan schema validation, execution-claim rejection and backend restrictions.
- Workflow tests: ambiguous alternatives cannot start an investigation; legacy fallback keeps static analysis as the default.

### Revised execution estimates

| Measure | Previous | Current estimate | Proof state |
|---|---:|---:|---|
| Overall implementation maturity | 72% | **74%** | Estimate only |
| Proof/validation closure | 68% | **68%** | No increase until new workflows complete |
| Natural-language intent compilation | 30% | **58%** | Implementation committed; native and held-out corpus proof pending |
| Rust local API hardening | 45% integration assurance | **60% for standalone server only** | Tests committed; runtime exposure/auth limits remain |
| Legacy Python GUI API trust-boundary closure | 45% | **45%** | Still open; 42-route audit is not complete |

Do not combine the standalone Rust server score with the legacy Python GUI score. The Rust API has a narrower route surface and loopback-only deployment contract.

### Remaining phase blockers

1. Complete authentication, tenant/object ownership and request-budget tests for the legacy Python GUI endpoints. New work should migrate to Rust, but existing endpoints cannot be declared secure merely because the new Rust server is safer.
2. Run and fix Rust unit tests, Python bridge tests, full regression, ground-truth corpus and Windows/iOS/Linux hosted qualification on the latest main commit.
3. Validate the Rust compiler against a held-out natural-language corpus with objective/slot accuracy, ambiguity handling and safety false-allow metrics.
4. Expand the IR to include explicit target selectors, format/architecture hints, evidence constraints, budgets and typed dependency edges before calling it a complete capability DAG.
5. Keep Python fallback only for migration compatibility; remove it only after all supported installation paths reliably build/load the Rust library and pass parity tests.


## 10. Legacy GUI P0 trust-boundary implementation update

A further security increment now closes the previously identified P0 investigation/job/debug/pipeline ingress gaps in the legacy GUI. These changes are compatibility/security maintenance around the existing Python HTTP handler; new compiler and server capability logic remains Rust-first.

### Implemented controls

- `POST /api/investigate/compile` now requires a cryptographically verified bearer principal.
- `POST /api/investigate/start` requires a verified principal with analyst/lead modify permission, validates the target path, and binds the investigation to the principal's tenant.
- Investigation background jobs store `owner_uid` and `tenant_id`. Job status reads require verified authentication and exact owner + tenant match.
- Investigation status reads require verified authentication and tenant equality; cross-tenant IDs are indistinguishable from missing IDs.
- `POST /api/pipeline` now replaces the side-effecting GET pipeline route; jobs are owner/tenant bound and the pipeline scope no longer grants artifact modification by default.
- `POST /api/cloud/sync` and `POST /api/force-exec` replace their side-effecting GET routes. Force-exec continues to require the existing signed, target-bound HIL grant and central authorization boundary.
- `POST /api/debug` now owns debugger controls; GET debugger control is rejected with 405.
- GET requests to the old pipeline, cloud-sync and force-exec paths are rejected with 405.
- The unauthenticated status response no longer returns the server's local default-binary filesystem path.
- Workbench UI requests prompt for a verified bearer token and retain it only in page memory; they do not write it to localStorage.
- Regression coverage added for unauthenticated investigation compile/start, job/status reads and side-effecting GET rejection.

### Remaining API work

The P0 trust-boundary defects above are addressed in source, but the complete 42-path audit is **not closed**. Remaining work is route-by-route authorization for every read endpoint, path/target ownership consistency, request-size and concurrency budgets, CPU/time cancellation, error redaction, and method/contract parity. The standalone Rust server remains unauthenticated and loopback-only.

### Updated estimated status

| Measure | Estimate |
|---|---:|
| Overall implementation maturity | **75%** |
| Proof/validation closure | **68% pending current hosted matrix** |
| Natural-language compiler | **58% implementation** |
| Legacy GUI P0 trust-boundary controls | **75% implementation** |
| Full legacy API route assurance | **55%** |

These are engineering estimates, not measured test coverage. Phase closure still requires all configured hosted workflows and the full Python regression suite to pass on the final commit.


### API inventory reconciliation after method migration

The original assessment recorded the baseline distribution before the remediation. Current source contains **41 unique API paths plus the root page**: **11 POST branches and 34 GET branches**. Four GET branches (pipeline, cloud sync, force-exec and debugger) are retained only as 405 rejection stubs; their functional operations are POST-only.


**Owner isolation refinement:** investigation records now store both `owner_uid` and `tenant_id`. Status reads require exact owner and tenant matches, and HIL decisions for API-created investigations require the same verified owner principal. Same-tenant cross-user status access returns 404.


## Follow-on phase: reliability and trust-boundary regression closure

The first full regression run on commit `9acee9b81b94` exposed two failures across Python 3.10, 3.11 and 3.12:

1. The HIL rejection-pivot test described suspicious static analysis but expected a dynamic-execution approval gate. The test request was ambiguous relative to the explicit policy: suspicious-behavior analysis is static by default, and only explicit runtime verbs request sandbox execution. The test now explicitly requests dynamic sandbox execution. A paired regression asserts that the same suspicious-behavior request without runtime verbs completes statically and never invokes the micro-visor.
2. The workbench still used blocking browser dialogs for bearer-token and signed HIL-grant input despite its non-blocking modal design. These inputs now use the existing in-app modal; bearer tokens use a password field and approval grants use a multiline field. Cancellation resolves without submitting. The pipeline and cloud-sync entry points now await token acquisition.

The follow-on validation asserts no browser prompt/alert calls remain in the served HTML and that the in-app authentication and HIL grant flows are present. This corrects the code and the test contract rather than weakening the safety policy.

**CI state:** the follow-up hosted run on commit `f421ee84bed4bef48c49b50de5f2dedbcb95bba8` passed the configured Morrow CI, iOS native qualification and ground-truth corpus workflows. This closes that hosted-run blocker, not the broader 41-path route audit, held-out NLP corpus or universal correctness proof.

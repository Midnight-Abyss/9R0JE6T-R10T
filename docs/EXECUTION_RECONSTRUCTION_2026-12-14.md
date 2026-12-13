# Morrow execution reconstruction — 2026-12-14

**Baseline:** `main` at `a6cb59138adc7e732459b50e9a0c58491404bcf4`  
**Repository:** https://github.com/Midnight-Abyss/Morrow  
**Execution policy:** direct-to-main; no hanging PRs; priority-first, easiest-to-hardest within priority, dependency-aware and non-linear.  
**Scope constraint:** implement dependable, testable capabilities only. Do not introduce experimental features, speculative engines, or feature-flagged research prototypes into this execution phase.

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
9. Native parity: Python remains authoritative; Rust classifier remains shadow-only until it passes the same versioned corpus and parity gates. Never let classifier output authorize an operation.

Current implementation evidence and limitations:
- `reverse_forge/intent_engine.py` has nine objective enum values (eight keyword maps plus GENERAL_RECON fallback).
- Classification uses substring keyword scoring; multiword matches receive more weight than single tokens.
- It does not implement a formal grammar, token boundaries, negation, clause composition, slot extraction or ambiguity resolution.
- Dynamic/HIL flags are inferred from keyword presence. For example, `trace` appears in data-flow language and also triggers the dynamic-intent check. This conflates static trace analysis with live execution intent.
- Format assumptions default to a standard PE/ELF executable even when the format is unknown; assumptions must be explicit and non-authoritative.
- Python is the default authority; optional Rust shadow telemetry exists. Native authoritative mode is opt-in and must remain disabled until parity qualification.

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

Static source inventory of `reverse_forge/gui_server.py` found **42 explicit API paths**: 7 POST and 35 GET, in addition to the root page. This is a source inventory, not a live-server test or a claim that every route is reachable in every deployment.

### P0 — Assess first

| Method | Path | Source observation | Required validation |
|---|---|---|---|
| POST | `/api/investigate/compile` | Handler parses intent/path and compiles a spec; no route-local auth check is visible | Auth policy, request size/schema, path disclosure, parser DoS, target scope |
| POST | `/api/investigate/start` | Creates investigation and queues a background job; no route-local auth check is visible | Authentication, authorization, tenant binding, job exhaustion, duplicate submissions, budgets |
| GET | `/api/jobs` | Returns job by caller-supplied ID without route-local auth visible | Job ownership, tenant isolation, IDOR, output leakage |
| GET | `/api/investigate/status` | Returns investigation state by ID without route-local auth visible | Ownership, tenant isolation, IDOR, sensitive target/evidence disclosure |
| GET | `/api/cloud/sync` | Performs cloud synchronization from a GET handler; verified auth and modify role are checked | Change to POST, CSRF/origin semantics, replay/idempotency, tenant/path binding, bounded input |
| GET | `/api/debug` | GET actions include reset, step, continue and breakpoint operations | Side-effecting GET, authorization, session isolation, shared debugger races |
| GET | `/api/force-exec` | Verified auth, RBAC, scope and approval-grant checks are present; invokes bounded in-memory micro-visor | Grant replay, target hash binding, scope bypass, CPU/memory budget, concurrent invocation and audit evidence |

The absence of a route-local check is a **review lead**, not by itself proof of a vulnerability: inspect class-wide middleware, trusted-origin behavior, deployment exposure and caller context before assigning severity.

### P1 — Assess next

| Method | Path group | Required validation |
|---|---|---|
| GET | `/api/function`, `/api/decompile`, `/api/decompile-fuse`, `/api/analyze`, `/api/cfg`, `/api/inspect`, `/api/query`, `/api/hex` | Path traversal/symlinks, target size, bounded reads, CPU/memory exhaustion, output limits, stale project binding |
| GET | `/api/pcap`, `/api/memory-dump`, `/api/container`, `/api/bytecode`, `/api/config-extract`, `/api/vulns`, `/api/yara`, `/api/bridge`, `/api/imhex` | Parser fuzz regressions, range limits, decompression/resource budgets, path scope and error leakage |
| GET | `/api/native-rust`, `/api/rust-bench` | Command allowlist, worker isolation, concurrency and resource exhaustion |
| GET | `/api/load`, `/api/pipeline` | State mutation through GET, job admission controls, path binding, cancellation and replay |
| GET | `/api/project/export`, `/api/project/state`, `/api/export-header` | Project ownership, sensitive metadata, tenant separation and output limits |
| POST | `/api/upload`, `/api/annotate`, `/api/project/import`, `/api/patch` | Auth/RBAC, approval grant, path validation, file size, transaction atomicity and audit log |

### P2 — Contract and operational checks

- GET `/api/status`: information disclosure and truthful runtime/version metadata.
- GET `/api/capabilities`: ensure catalog does not advertise unwired or policy-blocked capabilities as executable.
- GET `/api/cloud/status`: ensure unauthenticated callers cannot receive account or tenant details.
- GET `/api/canvas`: input bounds and CPU/memory limits.
- POST `/api/investigate/approve`: single-use grant, principal/tenant/target binding, TOCTOU revalidation and approval audit.
- Root `/` and `/index.html`: security headers, origin/CSP policy and static asset integrity.

Endpoint test standards: OWASP ASVS access control and input validation; OWASP API Security Top 10 (especially BOLA, unrestricted resource consumption, security misconfiguration and unsafe API consumption); NIST SSDF for release evidence. Treat each handler as a separate trust boundary.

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

## 6. Next execution phase — Natural-language compiler and endpoint trust-boundary closure

The next phase is a combined correctness increment, not a research prototype.

**Workstream A — Endpoint trust boundary**
1. Build a machine-readable method/path/handler inventory from the current source.
2. Trace class-wide origin/auth handling and per-route auth/scope checks.
3. Add regression tests for investigation compile/start, job/status ownership and side-effecting GET handlers.
4. Move state-changing GET operations to POST where compatibility permits; retain explicit deprecation behavior for existing clients.
5. Apply request-size, concurrency, work-budget and cancellation limits.
6. Run the focused endpoint suite, full Python suite, native tests and all three hosted workflows.

**Workstream B — Grammar-to-plan compiler**
1. Define a versioned typed intent IR and grammar contract.
2. Implement normalization, tokenization, clause/slot parsing, negation and ambiguity handling deterministically.
3. Lower valid IR into a bounded capability DAG; enforce static-only policy before dispatch.
4. Preserve Python authority; compare Rust in shadow mode only.
5. Add a versioned paraphrase/adversarial corpus and safety-specific metrics.
6. Integrate only after parser, planner and policy tests pass.

**Workstream C — Recovery of useful deferred work**
- Return-value propagation: assess the required ABI and oracle fixtures; implement only if evidence supports a bounded contract.
- Heap/escaped-pointer/interprocedural aliasing: first define conservative unknown semantics and test corpus; do not reuse unsound heuristics.
- Specialist range/stream contracts: continue independent engines when exact reads, cancellation and coverage can be proven.

**Non-linear scheduling rule:** finish any independent endpoint or parser slice as soon as its contract and tests are complete; do not wait for unrelated hard items. Never bypass failing tests, loosen assertions to make CI green, or merge unverified dependent work.

## 7. Proof checklist for phase closure

- [ ] Route inventory and method semantics checked against source.
- [ ] Authentication, authorization, tenant and object ownership verified.
- [ ] Unauthenticated and cross-tenant regression tests pass.
- [ ] Side-effecting GET routes corrected or explicitly justified.
- [ ] Request/resource exhaustion tests pass.
- [ ] Intent grammar and IR schema versioned.
- [ ] Negation, ambiguity, conjunction and conflicting-constraint tests pass.
- [ ] Static-only policy cannot be bypassed by natural-language phrasing.
- [ ] Python/Rust shadow parity measured on held-out corpus.
- [ ] Full local test suite, native qualification and all hosted workflows pass.
- [ ] README, feature map, capability matrix and roadmap agree with observed implementation.

## 8. Evidence references

- Latest commit: https://github.com/Midnight-Abyss/Morrow/commit/a6cb59138adc7e732459b50e9a0c58491404bcf4
- Main CI: https://github.com/Midnight-Abyss/Morrow/actions/runs/49158001505
- iOS qualification: https://github.com/Midnight-Abyss/Morrow/actions/runs/49158001311
- Ground-truth corpus: https://github.com/Midnight-Abyss/Morrow/actions/runs/49158001279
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

**CI state:** the preceding run's native Rust, cross-platform native builds, binary qualification, packaging, Windows containment, iOS native build, and ground-truth jobs passed. Its full regression job failed on the two issues above. The remediation commits require a fresh complete CI run; do not count them as passing until that run completes.

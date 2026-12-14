# Morrow Security Audit — 2026-12-14

## Scope and checkpoint

- Repository: Midnight-Abyss/Morrow
- Pre-remediation source checkpoint: 2be0757c100c4fa532f8c34569f8603640b9a032
- Existing remediation changes were preserved; generated .venv/ and reports/ artifacts are not part of the source commit.
- This is a source and test audit, not a live production deployment assessment.

## Verified qualification

| Gate | Evidence | Result |
|---|---|---:|
| Python full suite | Python 3.12; delegated cgroup v2 scope; 202.54 seconds | 1,308 passed, 5 skipped, 129 subtests passed, 1 expected ZIP-fixture warning |
| Rust all-feature tests | cargo test --all-features | 44 passed |
| Rust formatting | cargo fmt --all -- --check | Passed |
| Rust lint | cargo clippy --all-targets --all-features -- -D warnings | Passed |
| GUI/API and HIL focused tests | Four focused test modules | 111 passed, 58 subtests passed |
| Worker containment focused tests | Delegated Linux cgroup v2 scope | 25 passed, 5 skipped, 9 subtests passed |
| Default Rust release build | cargo build --release --locked | Passed |
| Python dependency audit | pip-audit against the project venv | No known vulnerabilities reported; local morrow distribution skipped because it is not on PyPI |

The optional full-crates release build was stopped after prolonged compilation of vendored unicorn-engine-sys QEMU sources. This was an intentional time-saving cancellation, not a compiler failure. All-feature Rust tests and Clippy passed; the default optimized release build passed. The first pushed checkpoint (7c911cd8120b3a4c9780b058e19a2818e1d7a9d9) passed all three hosted workflows, including the iOS native qualification.

## Security controls verified

### Rust workflow and NLP
- Investigation stage advancement no longer fabricates tool evidence.
- Dynamic execution stages fail closed until a signed, target-bound HIL grant can be verified by the Rust boundary.
- The newer natural-language compiler has regression coverage for negation, alternatives, mixed objectives, target extraction, budgets, and non-execution guarantees.
- The legacy keyword classifier still emits a heuristic score. Its 0.95 value is not a calibrated probability and must not be used as authorization or execution confidence.

### FFI
- FFI entry points enforce null, length, and output-capacity bounds.
- Unsafe pointer contracts now explicitly state the non-overlap precondition for input/output buffers and distinct output pointers where applicable.
- Caller-provided pointer validity remains an unsafe ABI contract; boundary checks cannot prove arbitrary foreign pointer validity.

### HTTP and filesystem handling
- The Rust local HTTP server checks origin/host consistency, Fetch Metadata, method restrictions, request size limits, and JSON escaping.
- Target-file opening rejects symlink path components and verifies file identity across the open operation using device/inode on Unix.
- Symlink escape and parent traversal regressions pass.
- This local server remains a local interface, not a substitute for a general-purpose authenticated remote service.

### HIL authorization
- Approval validation binds tenant, operation, canonical target path, target SHA-256, parameter hash, expiry, key ID, and signature.
- Empty or missing target-path bindings are rejected.
- Focused authorization regressions passed.

### Worker containment
- Linux cgroup v2 and Windows Job Object implementations are present.
- In a delegated systemd cgroup v2 scope, real kernel regressions passed for memory.max/OOM events, pids.max/process limits, and aggregate process-tree CPU accounting through cpu.stat. Parent-side termination enforces the aggregate CPU budget; RLIMIT_CPU remains the per-process fallback.
- Full delegated worker suite: 8 passed, 3 Windows-only skips before the process and CPU tests were added; final full Python suite subsequently passed with the added cases active.
- Windows hosted containment qualification passed in the first pushed checkpoint's CI.

## Open findings and qualification gaps

1. P1 — Cross-platform final CI: rerun the full hosted workflow on the next commit containing the delegated Linux containment fixes.
2. P2 — NLP confidence semantics: replace or rename heuristic keyword confidence with a calibrated/validated score or an explicitly named match score. Maintain abstention on ambiguous input.
3. P2 — Python supply-chain reproducibility: requirements.lock was incomplete, stale, and not consumed by CI. It is now explicitly labelled non-authoritative. CI currently installs from version ranges in pyproject.toml; generate a complete platform-aware hash lock and use it in release workflows.
4. P2 — Optional Rust feature value: full-crates pulls large optional dependencies (notably Unicorn/QEMU) but the current source does not demonstrate integration for all of them. Keep this feature opt-in until each adapter has functional evidence; avoid all-feature release builds on constrained hosts.
5. P2 — CPU quota semantics: aggregate CPU usage is monitored using cgroup cpu.stat and the parent kills the worker cgroup after the budget is exceeded; this is not a cpu.max bandwidth quota. Keep this distinction explicit in the API and metrics.

## Release decision

NOT YET RELEASE-CERTIFIED. Local Python/Rust regression and strict lint gates are green, but complete dependency locking, NLP confidence semantics, CPU bandwidth-quota semantics, and hosted CI on the newest commit remain open. Do not describe the current state as a complete security certification.

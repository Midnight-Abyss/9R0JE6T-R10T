# Morrow Security Audit — 2026-12-14

## Scope and checkpoint

- Repository: Midnight-Abyss/Morrow
- Pre-remediation source checkpoint: 2be0757c100c4fa532f8c34569f8603640b9a032
- Existing remediation changes were preserved; generated .venv/ and reports/ artifacts are not part of the source commit.
- This is a source and test audit, not a live production deployment assessment.

## Verified qualification

| Gate | Evidence | Result |
|---|---|---:|
| Python full suite | Python 3.12; 207.16 seconds | 1,305 passed, 6 skipped, 129 subtests passed |
| Rust all-feature tests | cargo test --all-features | 44 passed |
| Rust formatting | cargo fmt --all -- --check | Passed |
| Rust lint | cargo clippy --all-targets --all-features -- -D warnings | Passed |
| GUI/API and HIL focused tests | Four focused test modules | 111 passed, 58 subtests passed |
| Worker containment focused tests | Linux host | 27 passed, 4 skipped |
| Default Rust release build | cargo build --release --locked | Passed |
| Python dependency audit | pip-audit against the project venv | No known vulnerabilities reported; local morrow distribution skipped because it is not on PyPI |

The optional full-crates release build was stopped after prolonged compilation of vendored unicorn-engine-sys QEMU sources. This was an intentional time-saving cancellation, not a compiler failure. All-feature Rust tests and Clippy passed; the default optimized release build passed.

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
- The Linux hard-enforcement test was skipped because this EC2 host does not expose a delegated cgroup v2 hierarchy. Kernel-enforced Linux containment is therefore not qualified by this run.
- Windows hosted containment had passed in the previously recorded CI run; this local Linux run does not independently requalify Windows.

## Open findings and qualification gaps

1. P1 — Linux worker containment evidence: run the cgroup test on a host with a delegated cgroup v2 subtree and verify memory, pids, CPU, and cleanup enforcement under the kernel.
2. P2 — NLP confidence semantics: replace or rename heuristic keyword confidence with a calibrated/validated score or an explicitly named match score. Maintain abstention on ambiguous input.
3. P2 — Python supply-chain reproducibility: requirements.lock was incomplete, stale, and not consumed by CI. It is now explicitly labelled non-authoritative. CI currently installs from version ranges in pyproject.toml; generate a complete platform-aware hash lock and use it in release workflows.
4. P2 — Optional Rust feature value: full-crates pulls large optional dependencies (notably Unicorn/QEMU) but the current source does not demonstrate integration for all of them. Keep this feature opt-in until each adapter has functional evidence; avoid all-feature release builds on constrained hosts.
5. P1 — Cross-platform final CI: the full hosted workflow must pass on the final pushed commit. Local green tests do not replace hosted matrix qualification.

## Release decision

NOT YET RELEASE-CERTIFIED. Local Python/Rust regression and strict lint gates are green, but Linux delegated-cgroup enforcement, complete dependency locking, and final hosted CI remain open. Do not describe the current state as a complete security certification.

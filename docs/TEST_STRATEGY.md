# Morrow CI and verification strategy

**Scope:** Python package, native Rust/C core, binary-format qualification, differential corpus, iOS integration, and signed release evidence.

## Verification layers

1. **Unit and property-level tests:** Python and Rust parsing, instruction decoding, data-flow analysis, authorization boundaries, resource limits, malformed inputs, and cancellation.
2. **Subsystem integration:** Indexer/decompiler handoffs, workflow orchestration, immutable evidence snapshots, API boundaries, and native ABI integration.
3. **Adversarial validation:** Truncated and malformed PE/ELF/Mach-O inputs, archive expansion limits, path traversal, hostile tokens, resource-exhaustion cases, and native worker abnormal-exit/fallback/quarantine behavior.
4. **Differential and ground-truth corpus:** Compiled PE, ELF, and Mach-O fixtures with machine-readable evidence retained as workflow artifacts.
5. **Platform qualification:** Host executable analysis on Linux, Windows, and macOS; Rust native builds for Linux x86_64, Windows x86_64, macOS x86_64/arm64; iOS device and simulator ARM64.
6. **Release integrity:** Isolated wheel/sdist verification, native artifact checks, release validation, deterministic manifest, and GitHub OIDC-backed provenance.

## Required GitHub Actions workflows

| Workflow | Trigger | Gate |
|---|---|---|
| Morrow CI — Phase 4.1 Hardened Pipeline | Push/PR to main/master | Rust/C, clean packages, Python 3.10–3.12 regression, host-binary qualification, native builds |
| Morrow Ground-Truth Corpus | Push/PR to main, manual | Compiled corpus on Linux, Windows, macOS |
| Morrow iOS Native Qualification | Push/PR to main/master, manual | Device/simulator static libraries, XCFramework, Swift simulator tests |
| Windows Worker Containment Qualification | Push/PR to main/master | Real Windows Job Object assignment, effective limits, termination/kill-on-close, and native adapter worker success/crash/timeout/fallback |
| Morrow Release & Autonomous Benchmark | Version tag or manual | Python 3.10–3.13 across Linux/Windows/macOS, native matrix, signed release |

## CI invariants

- No test step may silently ignore a failure or use `|| true` as a test substitute.
- Every workflow has bounded job timeouts and explicit least-privilege token permissions.
- Windows Job Object enforcement is tested on a Windows host; Linux cgroup behavior is not used as a substitute for Windows qualification.
- Built-in native FFI calls use bounded worker IPC by default; abnormal process exit, invalid results, timeout, fallback and quarantine have dedicated regression coverage. The worker boundary is not described as a full OS sandbox.
- Concurrent runs for the same ref are cancelled for validation workflows; release publication is never cancelled mid-publication.
- Push release-evidence generation depends on Rust/C checks, clean package verification, and the complete Python regression matrix.
- Release assembly does not rerun the same full regression suite redundantly.
- Wheels remain platform-independent; native libraries are separate platform-specific assets.
- Archive and binary analysis tests use inert fixtures and must never execute analyzed samples.
- The standalone dossier CLI must use the verified disk-backed snapshot and exact-range reader; regression tests must assert it does not call the legacy whole-file materializer and that output coverage remains explicitly partial.
- Machine-readable corpus and release evidence are retained as downloadable workflow artifacts.
- A green job is evidence only for the checks it actually executed; platform qualification is not inferred from cross-compilation alone.

## Failure protocol

1. Identify the exact failing job, step, runner, interpreter, and commit SHA.
2. Retrieve the complete failing test/log context; distinguish code regressions from runner/toolchain or dependency failures.
3. Reproduce with the same interpreter/platform where possible.
4. Add or correct a regression test, apply the smallest coherent fix, and update documentation.
5. Push directly to `main` using a non-force update; allow the complete affected workflow set to run again.
6. Do not mark a phase complete while required checks remain queued, running, skipped unexpectedly, or failed.

## Local equivalents

```bash
cargo fmt --manifest-path rust_core/Cargo.toml --all
cargo check --manifest-path rust_core/Cargo.toml --all-targets
cargo clippy --manifest-path rust_core/Cargo.toml --all-targets -- -D warnings
cargo test --manifest-path rust_core/Cargo.toml -- --nocapture
python -m pytest -q
python -m build --wheel --sdist
```

The exact workflow run and commit SHA are the source of truth for current CI status; test counts in this document are intentionally not hard-coded.

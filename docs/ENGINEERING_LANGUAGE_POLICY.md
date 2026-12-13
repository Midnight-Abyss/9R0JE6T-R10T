# Engineering Language Policy

**Status:** Active engineering constraint  
**Effective:** 2026-12-14  
**Applies to:** New production capabilities, core refactors, native interfaces, and performance work.

## 1. Language hierarchy

1. **Rust is the default implementation language** for new production core functionality, parsers, analysis engines, workflow logic, policy enforcement, and performance-sensitive components.
2. **Python is transitional and integration-oriented.** Retain it where required by existing interfaces, test orchestration, corpus tooling, packaging, and compatibility. New core behavior should not expand the Python implementation surface without a documented dependency or migration reason.
3. **Assembly is selective, not a default.** Use it only for a demonstrated hot path, exact instruction/ABI semantics, or hardware-specific operation that cannot be expressed adequately in Rust. A benchmark must show a meaningful improvement over optimized Rust on supported hardware.
4. **C/C++ remains acceptable at established foreign-function boundaries** where a dependency or platform ABI requires it. New C/C++ core modules require an explicit rationale.

## 2. Authority and migration

- Rust becomes authoritative for a capability only after behavioral parity, ABI validation, cross-platform build qualification, and regression coverage are demonstrated.
- Until then, legacy Python remains a compatibility path; its status must be visible and it must not silently override a failed or invalid Rust result.
- If a Rust backend is detected as available but returns malformed, out-of-contract, or unsafe output, fail closed. Do not silently fall back to Python.
- No bulk rewrite solely to satisfy language preference. Migrate by capability boundaries with measurable acceptance criteria.

## 3. Safety and correctness

- Prefer safe Rust. Minimize `unsafe` and isolate it behind small, documented interfaces with explicit invariants.
- Native FFI payloads must be length-bounded, schema-validated, and versioned where compatibility requires it.
- Assembly must sit behind a safe Rust wrapper, include architecture-specific fallbacks, and receive dedicated tests.
- Performance claims require reproducible benchmarks with warm-up, multiple iterations, variance reporting, and correctness equivalence. The fastest implementation is not necessarily the shortest or lowest-level one.

## 4. Required decision record

For every proposed non-Rust production implementation, record:
- why Rust is insufficient or materially more costly;
- dependency, ABI, or platform constraints;
- security implications and ownership model;
- test and portability strategy;
- benchmark evidence when performance is the rationale.

## 5. Current migration posture

The Rust native core and Rust natural-language compiler are active implementation paths. The Python intent engine remains an adapter and compatibility layer. Do not describe the entire application as Rust-only until the remaining Python workflow, GUI, orchestration, and integration layers have actually been migrated and qualified.

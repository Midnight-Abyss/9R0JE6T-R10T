# Morrow release process

A release is eligible for publication only after the required workflow gates have completed successfully for the exact tagged commit.

## Required gates

1. Full Python regression matrix on Linux, Windows, and macOS for Python 3.10–3.13.
2. Rust formatting, check, Clippy, unit tests, and C fallback ABI/symbol verification.
3. Clean wheel and source-distribution build, archive-content inspection, and installation/import checks outside the repository checkout.
4. Host-binary qualification on Linux ELF, Windows PE, and macOS Mach-O.
5. Native library builds and artifact verification for Linux x86_64, Windows x86_64, macOS x86_64/arm64; separate iOS device and simulator ARM64 qualification.
6. Ground-truth corpus and differential evidence on Linux, Windows, and macOS.
7. Phase K release validator with all gates passing.
8. Schema-v2 `RELEASE-MANIFEST.json` with version, full source commit, source ref, workflow identity, corpus digest, SHA-256 hashes, and artifact sizes.
9. Sigstore-backed GitHub provenance attestation for every published artifact and manifest.
10. Consumer-side manifest hash verification and attestation verification against the expected repository and signer workflow.

## Integrity model

The manifest is an integrity record, not a signature. GitHub attestations provide signed provenance using short-lived Sigstore certificates and GitHub OIDC; no long-lived signing key is stored in repository secrets. Consumers should verify the manifest and every listed artifact, pinning repository and signer workflow. The workflow remains part of the trusted computing base.

## Publication rules

- Release builds run from the checked-out tag and never modify or commit generated files.
- Native libraries are distributed separately from the platform-independent Python wheel.
- The publication job depends on the complete regression matrix and all native build jobs.
- A failed or cancelled required job blocks publication.
- Manual workflow dispatch validates and assembles artifacts but does not create a GitHub Release unless the ref is a version tag.
- Never claim platform qualification from cross-compilation alone; the corresponding native runner must pass.

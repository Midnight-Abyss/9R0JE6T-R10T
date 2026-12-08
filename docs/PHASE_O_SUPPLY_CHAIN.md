# Phase O — Supply-chain integrity and platform qualification

GitHub artifact attestations backed by Sigstore and SLSA provenance are added
to the release workflow. The actions/attest action is pinned to v4.2.2 by SHA.
Attestations cover wheels, source distributions, native libraries, and the
release manifest. The manifest records hashes, sizes, source commit/ref, and
workflow identity. A hash manifest alone is not publisher authenticity.

Consumers verify hashes and provenance with reverse-forge-verify-release.
The verifier checks schema, project identity, commit, optional version/tag,
source-ref and source-commit binding, safe filenames, regular non-symlink files, sizes, hashes,
wheel/sdist presence, and attestations for the manifest and every asset.
Verification fails closed if GitHub CLI is missing or identity checks fail.

Native matrix jobs execute ABI verification on Linux x86-64, Windows x64,
macOS x86-64, and macOS ARM64. The verifier checks runner OS/architecture,
loads the shared library, validates ABI vectors, and requires RUST_NATIVE.
Windows adds the artifact directory to the DLL search scope.

A platform is qualified only after its GitHub-hosted matrix job succeeds.
Local Linux checks do not qualify Windows or macOS. The signing workflow
remains part of the trusted computing base; no long-lived private key is used.

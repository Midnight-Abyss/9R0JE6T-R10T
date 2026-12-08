# Reverse Forge release process

Required release gates:
1. Full pytest suite on the supported Python/OS matrix.
2. Rust release compilation and C fallback ABI check.
3. Phase K release validator with all gates passing.
4. Wheel and source-distribution builds.
5. Native libraries published separately from the universal wheel.
6. Schema-v2 RELEASE-MANIFEST.json with version, full source commit, source ref,
   workflow identity, corpus digest, SHA-256 hashes, and artifact sizes.
7. Sigstore-backed GitHub SLSA provenance attestation for every artifact and manifest.
8. Consumer-side hash and attestation verification against the expected repository
   and signer workflow.

The manifest is an integrity record, not a signature. GitHub attestations provide
signed provenance using short-lived Sigstore certificates and GitHub OIDC; no
long-lived signing key is stored in repository secrets. Consumers should verify
the manifest and every listed artifact, pinning repository and signer workflow.
The workflow remains part of the trusted computing base.

Release workflows build from the checked-out tag. They do not modify the repository,
commit generated files, or replace pre-existing native libraries. Platform
qualification requires successful execution on the corresponding GitHub runner.

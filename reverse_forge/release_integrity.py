"""Verify release hashes and GitHub SLSA provenance attestations."""
from __future__ import annotations
import argparse, hashlib, json, re, shutil, subprocess, sys
from pathlib import Path
HEX = re.compile(r"^[0-9a-f]{64}$")
COMMIT = re.compile(r"^(?:[0-9a-f]{40}|[0-9a-f]{64})$")
PREDICATE = "https://slsa.dev/provenance/v1"

def sha256_file(path):
    h = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()

def verify_manifest(manifest_path, dist_dir, *, expected_commit="", expected_version="", expected_tag=""):
    if manifest_path.is_symlink() or not manifest_path.is_file():
        raise ValueError("Manifest must be a regular non-symlink file")
    root = dist_dir.resolve(strict=True)
    if not root.is_dir():
        raise ValueError("Distribution path must be a directory")
    data = json.loads(manifest_path.read_text(encoding="utf-8"))
    project = data.get("project") if isinstance(data, dict) else None
    if (
        not isinstance(data, dict)
        or data.get("schema_version") != 2
        or project not in {"abyssal-forge", "reverse-forge"}
    ):
        raise ValueError("Unsupported manifest schema or project identity")
    version, commit = data.get("version"), data.get("source_commit")
    if not isinstance(version, str) or not version:
        raise ValueError("Manifest version missing")
    if not isinstance(commit, str) or not COMMIT.fullmatch(commit):
        raise ValueError("Manifest source commit must be a full hexadecimal commit")
    if expected_commit and commit != expected_commit.lower():
        raise ValueError("Manifest source commit mismatch")
    if expected_version and version != expected_version:
        raise ValueError("Manifest version mismatch")
    tag = expected_tag.removeprefix("refs/tags/").removeprefix("v") if expected_tag else ""
    if tag and version != tag:
        raise ValueError("Release tag does not match manifest version")
    provenance = data.get("provenance")
    if not isinstance(provenance, dict):
        raise ValueError("Manifest provenance missing")
    if expected_tag and provenance.get("source_ref") != "refs/tags/" + expected_tag.removeprefix("refs/tags/"):
        raise ValueError("Manifest source ref mismatch")
    integrity = data.get("integrity")
    if not isinstance(integrity, dict) or integrity.get("algorithm") != "sha256":
        raise ValueError("Unsupported integrity algorithm")
    if integrity.get("attestation_required") is not True or integrity.get("predicate_type") != PREDICATE:
        raise ValueError("Manifest does not require the expected provenance attestation")
    records = data.get("artifacts")
    if not isinstance(records, list) or not records:
        raise ValueError("Manifest artifact list is empty or invalid")
    names, verified = set(), []
    for record in records:
        if not isinstance(record, dict):
            raise ValueError("Invalid artifact record")
        name, digest, size = record.get("name"), record.get("sha256"), record.get("size")
        if not isinstance(name, str) or not name or Path(name).name != name or "/" in name or "\\" in name:
            raise ValueError("Artifact name must be a plain filename")
        if name in names:
            raise ValueError("Duplicate artifact entry: " + name)
        names.add(name)
        if not isinstance(digest, str) or not HEX.fullmatch(digest):
            raise ValueError("Invalid SHA-256 digest: " + name)
        if isinstance(size, bool) or not isinstance(size, int) or size < 0:
            raise ValueError("Invalid artifact size: " + name)
        path = root / name
        if path.is_symlink() or not path.is_file() or path.resolve().parent != root:
            raise ValueError("Artifact missing, unsafe, or not a regular file: " + name)
        if path.stat().st_size != size:
            raise ValueError("Artifact size mismatch: " + name)
        actual = sha256_file(path)
        if actual != digest:
            raise ValueError("Artifact SHA-256 mismatch: " + name)
        verified.append({"name": name, "path": str(path), "size": size, "sha256": actual})
    if not any(x["name"].endswith(".whl") for x in verified):
        raise ValueError("Manifest does not include a wheel")
    if not any(x["name"].endswith(".tar.gz") for x in verified):
        raise ValueError("Manifest does not include a source distribution")
    if not any(x["name"].endswith((".so", ".dll", ".dylib")) for x in verified):
        raise ValueError("Manifest does not include a native library")
    listed = {item["name"] for item in verified}
    release_files = {
        path.name for path in root.iterdir()
        if path.is_file() and (
            path.suffix in {".whl", ".so", ".dll", ".dylib"} or path.name.endswith(".tar.gz")
        )
    }
    unlisted = sorted(release_files - listed)
    if unlisted:
        raise ValueError("Unlisted release artifacts: " + ", ".join(unlisted))
    return {"schema_version": 2, "project": project, "version": version,
            "source_commit": commit, "source_ref": provenance.get("source_ref", ""),
            "verified_artifacts": verified, "hashes_valid": True}

def verify_attestations(paths, *, repository, signer_workflow, source_ref="", source_digest=""):
    gh = shutil.which("gh")
    if not gh:
        raise ValueError("GitHub CLI (gh) required for attestation verification")
    names = []
    for path in paths:
        cmd = [gh, "attestation", "verify", str(path), "--repo", repository,
               "--signer-workflow", signer_workflow, "--predicate-type", PREDICATE]
        if source_ref:
            cmd.extend(["--source-ref", source_ref])
        if source_digest:
            cmd.extend(["--source-digest", source_digest])
        subprocess.run(cmd, check=True, capture_output=True, text=True)
        names.append(path.name)
    return names

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--manifest", default="dist/RELEASE-MANIFEST.json")
    parser.add_argument("--dist-dir", default="dist")
    parser.add_argument("--expected-commit", default="")
    parser.add_argument("--expected-version", default="")
    parser.add_argument("--expected-tag", default="")
    parser.add_argument("--require-attestation", action="store_true")
    parser.add_argument("--repo", default="")
    parser.add_argument("--signer-workflow", default="")
    args = parser.parse_args()
    manifest, dist = Path(args.manifest), Path(args.dist_dir)
    result = verify_manifest(manifest, dist, expected_commit=args.expected_commit,
                             expected_version=args.expected_version, expected_tag=args.expected_tag)
    if args.require_attestation:
        if not args.repo or not args.signer_workflow:
            raise ValueError("--repo and --signer-workflow required with --require-attestation")
        files = [manifest.resolve()] + [Path(x["path"]) for x in result["verified_artifacts"]]
        ref = "refs/tags/" + args.expected_tag.removeprefix("refs/tags/") if args.expected_tag else ""
        result["attested_artifacts"] = verify_attestations(files, repository=args.repo,
            signer_workflow=args.signer_workflow, source_ref=ref,
            source_digest=result["source_commit"])
    else:
        result["attestation_verified"] = False
    print(json.dumps(result, indent=2, sort_keys=True))
    return 0

if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except (OSError, ValueError, KeyError, json.JSONDecodeError, subprocess.CalledProcessError) as exc:
        print(f"release verification failed: {exc}", file=sys.stderr)
        raise SystemExit(2)

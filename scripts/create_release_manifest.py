"""Create a deterministic SHA-256 manifest for validated release distributions."""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import subprocess
import sys
from pathlib import Path


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def read_project_name(root: Path) -> str:
    in_project = False
    for line in (root / "pyproject.toml").read_text(encoding="utf-8").splitlines():
        stripped = line.strip()
        if stripped.startswith("[") and stripped.endswith("]"):
            in_project = stripped == "[project]"
            continue
        if in_project and stripped.startswith("name") and "=" in stripped:
            return stripped.split("=", 1)[1].strip().strip(chr(34)).strip(chr(39))
    raise ValueError("pyproject.toml [project].name is missing")


def read_project_version(root: Path) -> str:
    in_project = False
    for line in (root / "pyproject.toml").read_text(encoding="utf-8").splitlines():
        stripped = line.strip()
        if stripped.startswith("[") and stripped.endswith("]"):
            in_project = stripped == "[project]"
            continue
        if in_project and stripped.startswith("version") and "=" in stripped:
            return stripped.split("=", 1)[1].strip().strip(chr(34)).strip(chr(39))
    raise ValueError("pyproject.toml [project].version is missing")


def current_commit(root: Path) -> str:
    result = subprocess.run(
        ["git", "rev-parse", "HEAD"],
        cwd=root,
        check=True,
        capture_output=True,
        text=True,
    )
    return result.stdout.strip()


def create_manifest(
    root: Path,
    dist_dir: Path,
    report_path: Path,
    *,
    tag: str = "",
    commit: str = "",
    source_ref: str = "",
    workflow_ref: str = "",
    workflow_sha: str = "",
) -> dict:
    project_name = read_project_name(root)
    version = read_project_version(root)
    normalized_tag = tag.removeprefix("refs/tags/").removeprefix("v") if tag else ""
    if normalized_tag and normalized_tag != version:
        raise ValueError(f"Release tag version {normalized_tag!r} does not match project version {version!r}")

    report = json.loads(report_path.read_text(encoding="utf-8"))
    gates = report.get("release_gates", {})
    if gates.get("ready_for_release_candidate") is not True:
        raise ValueError("Phase K release-validation report does not pass all release gates")

    artifacts = sorted(
        p for p in dist_dir.iterdir()
        if p.is_file() and (p.suffix in {".whl", ".so", ".dll", ".dylib"} or p.name.endswith(".tar.gz"))
    )
    wheels = [p for p in artifacts if p.suffix == ".whl"]
    sdists = [p for p in artifacts if p.name.endswith(".tar.gz")]
    if not wheels or not sdists:
        raise ValueError("Expected at least one wheel and one .tar.gz source distribution")
    if any(p.is_symlink() for p in artifacts):
        raise ValueError("Release artifacts must not be symbolic links")

    source_commit = commit or current_commit(root)
    if len(source_commit) not in {40, 64} or any(
        ch not in "0123456789abcdef" for ch in source_commit.lower()
    ):
        raise ValueError("Source commit must be a full 40- or 64-character hexadecimal identifier")

    return {
        "schema_version": 2,
        "project": project_name,
        "version": version,
        "source_commit": source_commit,
        "provenance": {
            "builder": "GitHub Actions" if workflow_ref else "local",
            "source_ref": source_ref or os.environ.get("GITHUB_REF", ""),
            "workflow_ref": workflow_ref or os.environ.get("GITHUB_WORKFLOW_REF", ""),
            "workflow_sha": workflow_sha or os.environ.get("GITHUB_WORKFLOW_SHA", ""),
        },
        "release_validation": {
            "schema_version": report.get("schema_version"),
            "stable_corpus_digest": report.get("reproducibility", {}).get("stable_corpus_digest"),
            "release_gates": gates,
        },
        "artifacts": [
            {
                "name": path.name,
                "size": path.stat().st_size,
                "sha256": sha256_file(path),
            }
            for path in artifacts
        ],
        "integrity": {
            "algorithm": "sha256",
            "manifest_excludes_itself": True,
            "attestation_required": True,
            "attestation_provider": "GitHub artifact attestations (Sigstore)",
            "predicate_type": "https://slsa.dev/provenance/v1",
        },
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--repo-root", default=str(Path(__file__).resolve().parents[1]))
    parser.add_argument("--dist-dir", default="dist")
    parser.add_argument("--report", default="reports/phase-k-release-validation.json")
    parser.add_argument("--output", default="dist/RELEASE-MANIFEST.json")
    parser.add_argument("--tag", default=os.environ.get("GITHUB_REF_NAME", "") if os.environ.get("GITHUB_REF_TYPE") == "tag" else "")
    parser.add_argument("--commit", default=os.environ.get("GITHUB_SHA", ""))
    parser.add_argument("--source-ref", default=os.environ.get("GITHUB_REF", ""))
    parser.add_argument("--workflow-ref", default=os.environ.get("GITHUB_WORKFLOW_REF", ""))
    parser.add_argument("--workflow-sha", default=os.environ.get("GITHUB_WORKFLOW_SHA", ""))
    args = parser.parse_args()

    root = Path(args.repo_root).resolve()
    dist_dir = Path(args.dist_dir)
    if not dist_dir.is_absolute():
        dist_dir = root / dist_dir
    report_path = Path(args.report)
    if not report_path.is_absolute():
        report_path = root / report_path
    output = Path(args.output)
    if not output.is_absolute():
        output = root / output

    manifest = create_manifest(
        root, dist_dir, report_path, tag=args.tag, commit=args.commit,
        source_ref=args.source_ref, workflow_ref=args.workflow_ref,
        workflow_sha=args.workflow_sha,
    )
    output.parent.mkdir(parents=True, exist_ok=True)
    temporary = output.with_name(output.name + ".tmp")
    temporary.write_text(json.dumps(manifest, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    os.replace(temporary, output)
    print(json.dumps({
        "manifest": str(output),
        "version": manifest["version"],
        "source_commit": manifest["source_commit"],
        "artifacts": len(manifest["artifacts"]),
        "stable_corpus_digest": manifest["release_validation"]["stable_corpus_digest"],
    }, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except (OSError, ValueError, KeyError, json.JSONDecodeError) as exc:
        print(f"release manifest error: {exc}", file=sys.stderr)
        raise SystemExit(2)

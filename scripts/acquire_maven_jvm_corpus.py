#!/usr/bin/env python3
"""Acquire licensed Maven Central JARs and representative classfiles for Morrow.

Only static parsing is performed. No Java class is loaded or executed.
"""
from __future__ import annotations

import argparse
import datetime as dt
import hashlib
import json
import os
import pathlib
import re
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request
import zipfile
import xml.etree.ElementTree as ET

from reverse_forge.jar_engine import JARAnalyzer
from reverse_forge.jvm_class_engine import JVMClassAnalyzer

ARTIFACTS = (
    ("org.apache.commons", "commons-lang3", "3.17.0"),
    ("commons-io", "commons-io", "2.18.0"),
    ("org.apache.commons", "commons-collections4", "4.4"),
    ("com.google.guava", "guava", "33.3.1-jre"),
    ("com.google.code.gson", "gson", "2.11.0"),
    ("com.fasterxml.jackson.core", "jackson-core", "2.18.2"),
    ("com.fasterxml.jackson.core", "jackson-databind", "2.18.2"),
    ("org.yaml", "snakeyaml", "2.3"),
    ("net.bytebuddy", "byte-buddy", "1.15.11"),
    ("org.apache.logging.log4j", "log4j-api", "2.24.3"),
)
MAVEN_BASE = "https://repo.maven.apache.org/maven2"
APACHE_LICENSE_URL = "https://www.apache.org/licenses/LICENSE-2.0.txt"
USER_AGENT = "Morrow-Upstream-Corpus/1.0 (+https://github.com/Midnight-Abyss/Morrow)"
MAX_JAR_BYTES = 64 * 1024 * 1024
MAX_POM_BYTES = 2 * 1024 * 1024
SOURCE_REPOSITORY_HINTS = {
    ("org.apache.commons", "commons-lang3"): "https://github.com/apache/commons-lang",
    ("commons-io", "commons-io"): "https://github.com/apache/commons-io",
    ("org.apache.commons", "commons-collections4"): "https://github.com/apache/commons-collections",
    ("com.google.guava", "guava"): "https://github.com/google/guava",
    ("com.google.code.gson", "gson"): "https://github.com/google/gson",
    ("com.fasterxml.jackson.core", "jackson-core"): "https://github.com/FasterXML/jackson-core",
    ("com.fasterxml.jackson.core", "jackson-databind"): "https://github.com/FasterXML/jackson-databind",
    ("org.yaml", "snakeyaml"): "https://bitbucket.org/snakeyaml/snakeyaml",
    ("net.bytebuddy", "byte-buddy"): "https://github.com/raphw/byte-buddy",
    ("org.apache.logging.log4j", "log4j-api"): "https://github.com/apache/logging-log4j2",
}


def utc_now() -> str:
    return dt.datetime.now(dt.timezone.utc).isoformat()


def sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def fetch(url: str, max_bytes: int) -> bytes:
    last_error = None
    for attempt in range(3):
        try:
            request = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
            with urllib.request.urlopen(request, timeout=30) as response:
                status = getattr(response, "status", 200)
                if status != 200:
                    raise RuntimeError(f"HTTP {status} for {url}")
                body = response.read(max_bytes + 1)
            if len(body) > max_bytes:
                raise RuntimeError(f"download exceeds {max_bytes} bytes: {url}")
            if not body:
                raise RuntimeError(f"empty response: {url}")
            return body
        except (urllib.error.URLError, TimeoutError, RuntimeError) as exc:
            last_error = exc
            if attempt < 2:
                time.sleep(1 + attempt)
    raise RuntimeError(f"fetch failed after three attempts: {url}: {last_error}")


def local_name(tag: str) -> str:
    return tag.rsplit("}", 1)[-1]


def child_text(node: ET.Element, name: str) -> str | None:
    for child in list(node):
        if local_name(child.tag) == name and child.text:
            return child.text.strip()
    return None


def pom_metadata(pom: bytes, group: str, artifact: str, version: str, pom_url: str) -> dict:
    root = ET.fromstring(pom)
    values = {local_name(item.tag): item.text.strip() for item in list(root) if item.text and local_name(item.tag) in {"groupId", "artifactId", "version"}}
    parent = next((item for item in list(root) if local_name(item.tag) == "parent"), None)
    actual_group = values.get("groupId") or (child_text(parent, "groupId") if parent is not None else None)
    actual_version = values.get("version") or (child_text(parent, "version") if parent is not None else None)
    if actual_group != group or values.get("artifactId") != artifact or actual_version != version:
        raise RuntimeError(f"POM coordinates mismatch for {group}:{artifact}:{version}")

    licenses = []
    scm_url = None
    project_url = None
    for node in list(root):
        name = local_name(node.tag)
        if name == "licenses":
            for license_node in list(node):
                if local_name(license_node.tag) != "license":
                    continue
                item = {local_name(child.tag): (child.text or "").strip() for child in list(license_node)}
                license_name = item.get("name", "")
                normalized = license_name.lower()
                spdx = "Apache-2.0" if "apache" in normalized and "2.0" in normalized else None
                licenses.append({
                    "name": license_name,
                    "url": item.get("url"),
                    "distribution": item.get("distribution"),
                    "spdx": spdx,
                })
        elif name == "scm":
            scm_url = child_text(node, "url") or child_text(node, "connection") or child_text(node, "developerConnection")
        elif name == "url":
            project_url = (node.text or "").strip() or None

    parent_coordinates = None
    if parent is not None:
        parent_coordinates = {
            "group_id": child_text(parent, "groupId"),
            "artifact_id": child_text(parent, "artifactId"),
            "version": child_text(parent, "version"),
        }
        if not all(parent_coordinates.values()):
            parent_coordinates = None

    scm_url = re.sub(r"^scm:git:", "", (scm_url or "").strip()) or None
    pom_repository = scm_url or project_url
    repository = SOURCE_REPOSITORY_HINTS.get((group, artifact)) or pom_repository
    source_family_id = SOURCE_REPOSITORY_HINTS.get((group, artifact)) or pom_repository or f"maven-project:{group}:{artifact}"
    return {
        "group_id": group,
        "artifact_id": artifact,
        "version": version,
        "coordinate": f"{group}:{artifact}:{version}",
        "source_family_id": source_family_id.rstrip("/"),
        "repository": repository,
        "pom_repository": pom_repository,
        "project_url": project_url,
        "licenses": licenses,
        "parent_coordinates": parent_coordinates,
        "pom_url": pom_url,
        "pom_sha256": sha256(pom),
    }


def resolve_pom_metadata(pom: bytes, group: str, artifact: str, version: str, pom_url: str, output_dir: pathlib.Path) -> dict:
    current_bytes = pom
    current_group, current_artifact, current_version = group, artifact, version
    current_url = pom_url
    chain = []
    child_metadata = None
    pom_dir = output_dir / "poms"
    pom_dir.mkdir(parents=True, exist_ok=True)
    inherited_licenses = []
    for depth in range(6):
        metadata = pom_metadata(current_bytes, current_group, current_artifact, current_version, current_url)
        if child_metadata is None:
            child_metadata = metadata
        pom_filename = f"{current_artifact}-{current_version}.pom" if depth == 0 else f"parent-{depth}-{current_artifact}-{current_version}.pom"
        (pom_dir / pom_filename).write_bytes(current_bytes)
        chain.append({
            "coordinate": f"{current_group}:{current_artifact}:{current_version}",
            "url": current_url,
            "sha256": metadata["pom_sha256"],
            "file": pom_filename,
        })
        if metadata["licenses"]:
            inherited_licenses.extend(metadata["licenses"])
        if any(item["spdx"] == "Apache-2.0" for item in inherited_licenses):
            break
        parent = metadata["parent_coordinates"]
        if not parent:
            break
        current_group, current_artifact, current_version = parent["group_id"], parent["artifact_id"], parent["version"]
        current_url = (
            f"{MAVEN_BASE}/{current_group.replace('.', '/')}/{current_artifact}/"
            f"{current_version}/{current_artifact}-{current_version}.pom"
        )
        current_bytes = fetch(current_url, MAX_POM_BYTES)
    apache = next((item for item in inherited_licenses if item["spdx"] == "Apache-2.0"), None)
    if apache is None:
        raise RuntimeError(f"no verified Apache-2.0 declaration in POM inheritance chain: {group}:{artifact}:{version}")
    if not child_metadata["repository"]:
        child_metadata["repository"] = child_metadata["source_family_id"]
    child_metadata["licenses"] = inherited_licenses
    child_metadata["license"] = apache
    child_metadata["pom_chain"] = chain
    child_metadata["license_basis"] = (
        "Apache-2.0 declared in Maven POM inheritance chain: "
        + "; ".join(f"{item['url']} sha256={item['sha256']}" for item in chain)
    )
    return child_metadata


def class_member(names: list[str]) -> str:
    candidates = [
        name for name in names
        if name.endswith(".class")
        and not name.endswith(("module-info.class", "package-info.class"))
        and not name.startswith("META-INF/versions/")
        and not name.startswith("/")
        and ".." not in name.split("/")
    ]
    if not candidates:
        raise RuntimeError("JAR contains no safe representative classfile")
    return sorted(candidates)[0]


def javap_oracle(class_bytes: bytes, class_name: str, expected_major: int, output_dir: pathlib.Path) -> dict:
    safe_name = re.sub(r"[^A-Za-z0-9_.-]", "_", class_name)
    path = output_dir / f"{safe_name}.class"
    path.write_bytes(class_bytes)
    result = subprocess.run(
        ["javap", "-verbose", str(path)],
        capture_output=True,
        text=True,
        timeout=30,
        check=False,
    )
    if result.returncode != 0:
        raise RuntimeError(f"javap rejected {class_name}: {result.stderr[-1000:]}")
    major_match = re.search(r"major version:\s*(\d+)", result.stdout)
    class_match = re.search(r"this_class:.*//\s*([^\s]+)", result.stdout)
    if not major_match or int(major_match.group(1)) != expected_major:
        raise RuntimeError(f"javap class version disagreement for {class_name}")
    if not class_match or class_match.group(1) != class_name:
        raise RuntimeError(f"javap class identity disagreement for {class_name}")
    return {
        "oracle": "javap -verbose",
        "oracle_version": subprocess.run(["javap", "-version"], capture_output=True, text=True, timeout=10, check=True).stdout.strip(),
        "outcome": "agree",
        "details": f"class={class_name}; major_version={expected_major}",
    }


def make_evidence(
    evidence_id: str,
    evidence_class: str,
    digest: str,
    source_uri: str,
    coordinate: str,
    repository: str,
    license_basis: str,
    collected_at: str,
    analysis_revision: str,
    engine: str,
    engine_version: str,
    oracle: str,
    oracle_version: str,
    oracle_details: str,
    artifact: dict,
    source_family_id: str,
    parent_ids: list[str] | None = None,
) -> dict:
    return {
        "evidence_id": evidence_id,
        "evidence_class": evidence_class,
        "sha256": digest,
        "source": {
            "uri": source_uri,
            "revision_or_release": coordinate.rsplit(":", 1)[-1],
            "repository": repository,
            "build_recipe": None,
            "toolchain": None,
        },
        "license": {
            "status": "verified",
            "identifier_or_basis": license_basis,
        },
        "collected_at": collected_at,
        "analysis_runs": [{
            "morrow_commit": analysis_revision,
            "engine": engine,
            "engine_version": engine_version,
            "outcome": "completed",
            "completed_at": collected_at,
        }],
        "oracle_checks": [{
            "oracle": oracle,
            "oracle_version": oracle_version,
            "outcome": "agree",
            "checked_at": collected_at,
            "details": oracle_details,
        }],
        "lineage": {
            "source_family_id": source_family_id,
            "build_family_id": None,
            "package_release_id": coordinate,
            "parent_evidence_ids": parent_ids or [],
        },
        "artifact": artifact,
    }


def acquire(output_dir: pathlib.Path) -> dict:
    output_dir.mkdir(parents=True, exist_ok=True)
    jar_dir = output_dir / "jars"
    class_dir = output_dir / "classes"
    pom_dir = output_dir / "poms"
    license_dir = output_dir / "licenses"
    for directory in (jar_dir, class_dir, pom_dir, license_dir):
        directory.mkdir(parents=True, exist_ok=True)

    license_bytes = fetch(APACHE_LICENSE_URL, MAX_POM_BYTES)
    license_text = license_bytes.decode("utf-8", "replace")
    if "Apache License" not in license_text or "Version 2.0" not in license_text:
        raise RuntimeError("canonical Apache-2.0 license text did not validate")
    (license_dir / "Apache-2.0.txt").write_bytes(license_bytes)
    license_digest = sha256(license_bytes)

    analysis_revision = os.environ.get("GITHUB_SHA", "").strip()
    if not analysis_revision:
        analysis_revision = subprocess.run(["git", "rev-parse", "HEAD"], capture_output=True, text=True, check=True).stdout.strip()
    collected_at = utc_now()
    evidence = []
    artifact_summaries = []
    seen_jar_hashes = set()
    seen_class_hashes = set()
    source_families = set()

    for group, artifact, version in ARTIFACTS:
        group_path = group.replace(".", "/")
        base = f"{MAVEN_BASE}/{group_path}/{artifact}/{version}"
        filename = f"{artifact}-{version}.jar"
        jar_url = f"{base}/{filename}"
        pom_url = f"{base}/{artifact}-{version}.pom"
        jar_bytes = fetch(jar_url, MAX_JAR_BYTES)
        pom_bytes = fetch(pom_url, MAX_POM_BYTES)
        metadata = resolve_pom_metadata(pom_bytes, group, artifact, version, pom_url, output_dir)
        source_families.add(metadata["source_family_id"])
        coordinate = metadata["coordinate"]
        jar_digest = sha256(jar_bytes)
        pom_digest = metadata["pom_sha256"]
        if jar_digest in seen_jar_hashes:
            raise RuntimeError(f"duplicate JAR SHA-256: {coordinate}")
        seen_jar_hashes.add(jar_digest)

        jar_path = jar_dir / filename
        jar_path.write_bytes(jar_bytes)

        with zipfile.ZipFile(jar_path) as archive:
            infos = archive.infolist()
            independent_bad_member = archive.testzip()
            if independent_bad_member is not None:
                raise RuntimeError(f"stdlib ZIP oracle found corrupt member: {coordinate}:{independent_bad_member}")
            independent_class_count = sum(1 for item in infos if item.filename.endswith(".class"))
            member = class_member([item.filename for item in infos])
            class_bytes = archive.read(member)

        jar_report = JARAnalyzer.analyze(jar_bytes)
        if jar_report.format != "JAR Archive" or jar_report.class_count != independent_class_count:
            raise RuntimeError(f"Morrow/stdlib JAR disagreement: {coordinate}")
        if jar_report.crc_validation != "passed" or jar_report.execution_performed:
            raise RuntimeError(f"JAR analyzer acceptance/safety failure: {coordinate}")

        class_report = JVMClassAnalyzer.analyze_bytes(class_bytes)
        class_name = class_report["class_name"]
        class_major = int(class_report["class_version"]["major"])
        oracle = javap_oracle(class_bytes, class_name, class_major, class_dir)
        class_digest = sha256(class_bytes)
        if class_digest in seen_class_hashes:
            raise RuntimeError(f"duplicate class SHA-256: {coordinate}:{member}")
        seen_class_hashes.add(class_digest)
        class_filename = f"{artifact}-{version}-{class_digest[:12]}.class"
        (class_dir / class_filename).write_bytes(class_bytes)

        license_basis = metadata["license_basis"] + "; canonical Apache-2.0 license SHA-256 " + license_digest
        jar_id = f"maven-jvm-jar:{group}:{artifact}:{version}"
        class_id = f"maven-jvm-class:{group}:{artifact}:{version}:{member}"
        jar_evidence = make_evidence(
            jar_id, "upstream_binary", jar_digest, jar_url, coordinate,
            metadata["repository"], license_basis, collected_at, analysis_revision,
            "JARAnalyzer", "Morrow", "Python stdlib zipfile", sys.version.split()[0],
            f"class_count={jar_report.class_count}; crc=passed; zipfile_testzip=None",
            {
                "name": filename, "size_bytes": len(jar_bytes), "format": "JAR",
                "architecture": "JVM bytecode", "download_url": jar_url,
                "archive_name": None, "archive_member": None, "package_sha256": None,
                "package_id": coordinate, "package_version": version, "member_path": None,
                "source_path": pom_url, "source_snapshot_sha256": pom_digest,
            },
            metadata["source_family_id"],
        )
        class_evidence = make_evidence(
            class_id, "upstream_binary", class_digest, jar_url, coordinate,
            metadata["repository"], license_basis, collected_at, analysis_revision,
            "JVMClassAnalyzer", "Morrow", oracle["oracle"], oracle["oracle_version"],
            oracle["details"],
            {
                "name": member, "size_bytes": len(class_bytes), "format": "JVM Class",
                "architecture": "JVM bytecode", "download_url": jar_url,
                "archive_name": filename, "archive_member": member,
                "package_sha256": jar_digest, "package_id": coordinate,
                "package_version": version, "member_path": member,
                "source_path": pom_url, "source_snapshot_sha256": pom_digest,
            },
            metadata["source_family_id"],
            [jar_id],
        )
        evidence.extend((jar_evidence, class_evidence))
        artifact_summaries.append({
            "coordinate": coordinate,
            "pom_chain": metadata["pom_chain"],
            "source_family_id": metadata["source_family_id"],
            "repository": metadata["repository"],
            "pom_repository": metadata["pom_repository"],
            "license": "Apache-2.0",
            "jar_sha256": jar_digest,
            "pom_sha256": pom_digest,
            "jar_size_bytes": len(jar_bytes),
            "class_member": member,
            "class_name": class_name,
            "class_sha256": class_digest,
            "class_size_bytes": len(class_bytes),
            "class_major_version": class_major,
            "jar_class_count": jar_report.class_count,
            "jar_crc_validation": jar_report.crc_validation,
            "oracle": oracle,
            "execution_performed": False,
        })

    if len(artifact_summaries) != 10 or len(source_families) < 3:
        raise RuntimeError(f"corpus diversity gate failed: artifacts={len(artifact_summaries)}, source_families={len(source_families)}")
    if len([item for item in evidence if item["artifact"]["format"] == "JAR"]) != 10:
        raise RuntimeError("JAR evidence count is not 10")
    if len([item for item in evidence if item["artifact"]["format"] == "JVM Class"]) != 10:
        raise RuntimeError("JVM class evidence count is not 10")

    manifest = {
        "schema_version": "1.0",
        "title": "Morrow licensed Maven Central JVM upstream corpus",
        "created_at_utc": collected_at,
        "analysis_revision": analysis_revision,
        "policy": "Static parsing only. No Java class is loaded or executed. POM license declarations and canonical Apache-2.0 text are retained as license evidence.",
        "counts": {
            "jvm_jar_upstream_binary": 10,
            "jvm_class_upstream_binary": 10,
            "distinct_source_families": len(source_families),
            "distinct_jar_sha256": len(seen_jar_hashes),
            "distinct_class_sha256": len(seen_class_hashes),
        },
        "license_evidence": {
            "spdx": "Apache-2.0",
            "canonical_url": APACHE_LICENSE_URL,
            "sha256": license_digest,
            "file": "licenses/Apache-2.0.txt",
        },
        "artifacts": artifact_summaries,
        "evidence": evidence,
    }
    (output_dir / "manifest.json").write_text(json.dumps(manifest, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    return manifest


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--output-dir", type=pathlib.Path, default=pathlib.Path("build/jvm-upstream-corpus"))
    args = parser.parse_args()
    manifest = acquire(args.output_dir)
    print(json.dumps({
        "counts": manifest["counts"],
        "source_families": sorted({item["lineage"]["source_family_id"] for item in manifest["evidence"]}),
        "analysis_revision": manifest["analysis_revision"],
        "execution_performed": False,
        "manifest": str(args.output_dir / "manifest.json"),
    }, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

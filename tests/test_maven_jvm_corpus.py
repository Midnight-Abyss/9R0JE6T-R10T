import importlib.util
import pathlib

import pytest


ROOT = pathlib.Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location(
    "acquire_maven_jvm_corpus", ROOT / "scripts" / "acquire_maven_jvm_corpus.py"
)
MODULE = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(MODULE)


def test_pom_metadata_requires_apache_license_and_source_family():
    pom = b"""<project>
      <groupId>com.example</groupId><artifactId>sample</artifactId><version>1.2.3</version>
      <licenses><license><name>Apache License, Version 2.0</name>
      <url>https://www.apache.org/licenses/LICENSE-2.0.txt</url></license></licenses>
      <scm><url>https://github.com/example/sample</url></scm>
    </project>"""
    result = MODULE.pom_metadata(pom, "com.example", "sample", "1.2.3", "https://repo.maven.apache.org/sample.pom")
    assert result["coordinate"] == "com.example:sample:1.2.3"
    assert result["source_family_id"] == "https://github.com/example/sample"
    assert result["licenses"][0]["spdx"] == "Apache-2.0"


def test_pom_metadata_rejects_unknown_license(tmp_path):
    pom = b"""<project>
      <groupId>com.example</groupId><artifactId>sample</artifactId><version>1.2.3</version>
      <licenses><license><name>Unknown License</name></license></licenses>
      <scm><url>https://github.com/example/sample</url></scm>
    </project>"""
    with pytest.raises(RuntimeError, match="no verified Apache-2.0 declaration"):
        MODULE.resolve_pom_metadata(pom, "com.example", "sample", "1.2.3", "https://repo.maven.apache.org/sample.pom", tmp_path)



def test_resolve_pom_metadata_inherits_parent_license(tmp_path, monkeypatch):
    child = b"""<project>
      <groupId>com.example</groupId><artifactId>sample</artifactId><version>1.2.3</version>
      <url>https://github.com/example/sample</url>
      <parent><groupId>com.example</groupId><artifactId>parent</artifactId><version>9.0</version></parent>
    </project>"""
    parent = b"""<project>
      <groupId>com.example</groupId><artifactId>parent</artifactId><version>9.0</version>
      <licenses><license><name>Apache License, Version 2.0</name></license></licenses>
    </project>"""
    monkeypatch.setattr(MODULE, "fetch", lambda url, limit: parent)
    result = MODULE.resolve_pom_metadata(
        child, "com.example", "sample", "1.2.3",
        "https://repo.maven.apache.org/sample.pom", tmp_path,
    )
    assert result["license"]["spdx"] == "Apache-2.0"
    assert result["source_family_id"] == "https://github.com/example/sample"
    assert len(result["pom_chain"]) == 2
    assert (tmp_path / "poms" / "parent-1-parent-9.0.pom").exists()

def test_pom_metadata_rejects_coordinate_mismatch():
    pom = b"""<project>
      <groupId>com.example</groupId><artifactId>other</artifactId><version>1.2.3</version>
      <licenses><license><name>Apache License, Version 2.0</name></license></licenses>
      <scm><url>https://github.com/example/sample</url></scm>
    </project>"""
    with pytest.raises(RuntimeError, match="coordinates mismatch"):
        MODULE.pom_metadata(pom, "com.example", "sample", "1.2.3", "https://repo.maven.apache.org/sample.pom")



def test_known_maven_coordinate_uses_canonical_upstream_repository():
    pom = b"""<project>
      <groupId>com.google.code.gson</groupId><artifactId>gson</artifactId><version>2.11.0</version>
      <licenses><license><name>Apache License, Version 2.0</name></license></licenses>
    </project>"""
    result = MODULE.pom_metadata(
        pom, "com.google.code.gson", "gson", "2.11.0",
        "https://repo.maven.apache.org/gson.pom",
    )
    assert result["source_family_id"] == "https://github.com/google/gson"
    assert result["repository"] == "https://github.com/google/gson"


def test_class_member_excludes_module_package_and_multirelease_entries():
    selected = MODULE.class_member([
        "module-info.class",
        "package-info.class",
        "META-INF/versions/17/com/example/Versioned.class",
        "com/example/Thing.class",
        "../escape.class",
    ])
    assert selected == "com/example/Thing.class"


def test_evidence_records_preserve_parent_lineage():
    item = MODULE.make_evidence(
        "class:sample", "upstream_binary", "a" * 64,
        "https://repo.maven.apache.org/sample.jar", "com.example:sample:1.0",
        "https://github.com/example/sample", "Apache-2.0", "2026-12-16T00:00:00Z",
        "1234567890abcdef", "JVMClassAnalyzer", "Morrow",
        "javap", "21", "class identity agrees",
        {"name": "Thing.class", "size_bytes": 10, "format": "JVM Class", "architecture": "JVM"},
        "https://github.com/example/sample", ["jar:sample"],
    )
    assert item["source"]["revision_or_release"] == "1.0"
    assert item["lineage"]["package_release_id"] == "com.example:sample:1.0"
    assert item["lineage"]["parent_evidence_ids"] == ["jar:sample"]
    assert item["license"]["status"] == "verified"
    assert item["analysis_runs"][0]["morrow_commit"] == "1234567890abcdef"

import importlib.util
import json
import pathlib
import re

ROOT = pathlib.Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location(
    "acquire_licensed_ebpf_corpus", ROOT / "scripts" / "acquire_licensed_ebpf_corpus.py"
)
MODULE = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(MODULE)


def test_families_are_pinned_commits_with_distinct_projects_and_sources():
    assert len(MODULE.FAMILIES) == 3
    projects = {family["project"] for family in MODULE.FAMILIES}
    assert projects == {"cilium/ebpf", "libbpf/libbpf-bootstrap", "aya-rs/aya"}
    for family in MODULE.FAMILIES:
        assert re.fullmatch(r"[a-f0-9]{40}", family["commit"])
        assert family["license_path"].startswith("LICENSE")
        assert family["sources"]
    assert re.fullmatch(r"[a-f0-9]{40}", MODULE.LIBBPF_HEADERS["commit"])


def test_make_evidence_records_reproducible_build_with_verified_license():
    record = MODULE.make_evidence(
        evidence_id="ebpf:example/project:examples/demo.bpf.c",
        digest="a" * 64,
        source_uri="https://github.com/example/project/blob/" + "b" * 40 + "/examples/demo.bpf.c",
        commit="b" * 40,
        repository="https://github.com/example/project",
        build_recipe="clang -O2 -g -target bpf -D__TARGET_ARCH_x86 -c examples/demo.bpf.c -o demo.bpf.o",
        toolchain="clang 18.1.3; bpftool v7.7.0; vmlinux.h from kernel BTF sha256:" + "c" * 64,
        license_basis="MIT; LICENSE at " + "b" * 40 + " SHA-256 " + "d" * 64,
        collected_at="2026-12-18T00:00:00+00:00",
        analysis_revision="e" * 40,
        engine_version="0.0.1",
        oracle_version="readelf 2.42; llvm-objdump 18.1.3; bpftool v7.7.0",
        oracle_details="sections=27/27 instructions=20/20 btf_types=25/25 bpf_license=Dual MIT/GPL",
        artifact={"name": "demo.bpf.o", "size_bytes": 1024, "format": "eBPF ELF object"},
        source_family_id="https://github.com/example/project.git",
    )
    assert record["evidence_class"] == "reproducible_build"
    assert record["license"]["status"] == "verified"
    assert record["source"]["revision_or_release"] == "b" * 40
    assert record["oracle_checks"][0]["outcome"] == "agree"
    assert record["lineage"]["source_family_id"] == "https://github.com/example/project.git"
    assert record["analysis_runs"][0]["morrow_commit"] == "e" * 40


def test_committed_ebpf_manifest_meets_corpus_gates():
    manifest_path = ROOT / "training_data" / "manifests" / "ebpf_upstream_corpus.json"
    if not manifest_path.exists():
        return
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    evidence = manifest["evidence"]
    assert len(evidence) == 15
    assert manifest["counts"]["distinct_source_families"] == 3
    assert len({row["sha256"] for row in evidence}) == 15
    assert len({row["lineage"]["source_family_id"] for row in evidence}) == 3
    for row in evidence:
        assert row["evidence_class"] == "reproducible_build"
        assert row["license"]["status"] == "verified"
        assert re.fullmatch(r"[a-f0-9]{40}", row["source"]["revision_or_release"])
        assert row["oracle_checks"][0]["outcome"] == "agree"
        assert row["artifact"]["source_path"]

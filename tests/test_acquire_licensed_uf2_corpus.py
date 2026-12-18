import importlib.util
import pathlib
import struct

import pytest


ROOT = pathlib.Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location(
    "acquire_licensed_uf2_corpus", ROOT / "scripts" / "acquire_licensed_uf2_corpus.py"
)
MODULE = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(MODULE)


def _block(no, total, addr, payload, family=0xE48BFF56):
    block = bytearray(512)
    struct.pack_into("<7I", block, 0, MODULE.UF2_MAGIC0, MODULE.UF2_MAGIC1, 0x2000, addr, len(payload), no, total)
    struct.pack_into("<I", block, 28, family)
    block[32:32 + len(payload)] = payload
    struct.pack_into("<I", block, 508, MODULE.UF2_MAGIC_END)
    return bytes(block)


def _image():
    return b"".join((
        _block(0, 2, 0x10000000, b"\x01\x02\x03\x04"),
        _block(1, 2, 0x10000004, b"\x05\x06\x07\x08"),
    ))


def test_independent_uf2_profile_agrees_with_morrow_parser():
    from reverse_forge.domain_data_engine import BinaryDomainEngine

    data = _image()
    profile = MODULE.independent_uf2_profile(data)
    image = BinaryDomainEngine.parse_uf2(data)
    assert profile == {"blocks": 2, "payload_bytes": 8, "family_ids": [0xE48BFF56]}
    assert image.blocks == 2 and image.byte_count == 8


def test_independent_uf2_profile_rejects_bad_magic():
    data = bytearray(_image())
    data[0] ^= 0xFF
    with pytest.raises(ValueError, match="magic"):
        MODULE.independent_uf2_profile(bytes(data))


def test_independent_uf2_profile_rejects_incomplete_block_set():
    data = _image()[:512]
    with pytest.raises(ValueError, match="incomplete"):
        MODULE.independent_uf2_profile(data)


def test_sources_span_three_organisations_and_three_families():
    organisations = {source["organisation"] for source in MODULE.SOURCES}
    families = {source["family"] for source in MODULE.SOURCES}
    assert len(organisations) >= 3
    assert len(families) >= 3
    assert len({name for source in MODULE.SOURCES for name, _ in source["artifacts"]}) >= 10


def test_make_evidence_records_verified_license_and_upstream_class():
    record = MODULE.make_evidence(
        "uf2:example:image.uf2",
        "a" * 64,
        "https://example.invalid/image.uf2",
        "v1.0.0",
        "https://github.com/example/project",
        "MIT; upstream LICENSE SHA-256 " + "b" * 64,
        "2026-12-18T00:00:00+00:00",
        "c" * 40,
        "0.0.1",
        "3.12.0",
        "blocks=2; payload_bytes=8; family_ids=[3834316630]",
        {"name": "image.uf2", "size_bytes": 1024, "format": "UF2"},
        "https://github.com/example/project",
    )
    assert record["evidence_class"] == "upstream_binary"
    assert record["license"]["status"] == "verified"
    assert "MIT" in record["license"]["identifier_or_basis"]
    assert record["oracle_checks"][0]["outcome"] == "agree"
    assert record["lineage"]["source_family_id"] == "https://github.com/example/project"

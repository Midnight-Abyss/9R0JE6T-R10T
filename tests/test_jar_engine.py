import io
import struct
import zipfile
import pytest

from reverse_forge.jar_engine import JARAnalyzer as E, JARFormatError


def make_jar(index=1, include_manifest=True):
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w", compression=zipfile.ZIP_DEFLATED) as archive:
        class_bytes = b"\xCA\xFE\xBA\xBE" + struct.pack(">HH", 0, 52) + bytes([index]) * 8
        archive.writestr(f"morrow/Sample{index}.class", class_bytes)
        if include_manifest:
            archive.writestr("META-INF/MANIFEST.MF",
                             f"Manifest-Version: 1.0\nMain-Class: morrow.Sample{index}\n")
    return buffer.getvalue()


@pytest.mark.parametrize("index", range(1, 11))
def test_ten_jar_samples_are_classified_and_parsed(index):
    raw = make_jar(index)
    assert E.sniff(raw) == "JAR Archive"
    report = E.analyze(raw)
    assert report.format == "JAR Archive"
    assert report.class_count == 1
    assert report.manifest_version == "1.0"
    assert report.main_class == f"morrow.Sample{index}"
    assert report.class_versions == ["52.0"]
    assert report.crc_validation == "passed"
    assert report.execution_performed is False


def test_android_apk_container_classification():
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as archive:
        archive.writestr("AndroidManifest.xml", b"manifest")
        archive.writestr("classes.dex", b"dex\n035\x00" + bytes(16))
    raw = buffer.getvalue()
    assert E.sniff(raw) == "Android APK"
    report = E.analyze(raw)
    assert report.format == "Android APK"
    assert report.dex_count == 1


def test_generic_zip_is_not_misclassified_as_jar():
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as archive:
        archive.writestr("readme.txt", "data")
    assert E.sniff(buffer.getvalue()) == "ZIP Archive"


def test_path_traversal_member_is_reported_without_extraction():
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as archive:
        archive.writestr("../outside.txt", "data")
    report = E.analyze(buffer.getvalue())
    assert any("unsafe archive path" in item for item in report.path_anomalies)


def test_duplicate_member_names_are_reported():
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as archive:
        archive.writestr("same.txt", "one")
        archive.writestr("same.txt", "two")
    report = E.analyze(buffer.getvalue())
    assert any("duplicate member name" in item for item in report.path_anomalies)


def test_corrupt_member_crc_is_rejected():
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w", compression=zipfile.ZIP_STORED) as archive:
        archive.writestr("data.bin", b"ABCDEFGH")
    raw = bytearray(buffer.getvalue())
    name_len = int.from_bytes(raw[26:28], "little")
    extra_len = int.from_bytes(raw[28:30], "little")
    raw[30 + name_len + extra_len] ^= 0x01
    with pytest.raises(JARFormatError):
        E.analyze(bytes(raw))


def test_entry_budget_is_enforced(monkeypatch):
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as archive:
        for index in range(3):
            archive.writestr(f"{index}.txt", "x")
    monkeypatch.setattr(E, "MAX_ENTRIES", 2)
    with pytest.raises(JARFormatError):
        E.analyze(buffer.getvalue())


def test_correlation_engine_routes_jar_container(tmp_path):
    from reverse_forge.correlation_engine import CorrelationEngine
    target = tmp_path / "sample.jar"
    target.write_bytes(make_jar(4))
    result = CorrelationEngine().analyze_artifact(str(target), run_ghidra=False)
    assert result["detected_format"] == "JAR Archive"
    assert result["structural_analysis"]["class_count"] == 1
    assert result["tool_radare2"]["status"] == "skipped"

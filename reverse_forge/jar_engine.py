"""Bounded ZIP/JAR/APK container inspection without extraction or execution."""
from __future__ import annotations
from dataclasses import dataclass
import io
import re
import zipfile
from typing import Dict, List


class JARFormatError(ValueError):
    pass


@dataclass(frozen=True)
class JARReport:
    format: str
    member_count: int
    class_count: int
    dex_count: int
    total_uncompressed_bytes: int
    total_compressed_bytes: int
    manifest_version: str | None
    main_class: str | None
    multi_release: bool
    encrypted_members: List[str]
    path_anomalies: List[str]
    class_versions: List[str]
    crc_validation: str
    execution_performed: bool = False


class JARAnalyzer:
    MAX_ENTRIES = 10000
    MAX_TOTAL_UNCOMPRESSED = 256 * 1024 * 1024
    MAX_MEMBER_UNCOMPRESSED = 32 * 1024 * 1024
    MAX_MANIFEST_BYTES = 1024 * 1024

    @classmethod
    def sniff(cls, data: bytes) -> str:
        if len(data) < 4 or data[:2] != b"PK":
            return "Unknown"
        if len(data) > cls.MAX_TOTAL_UNCOMPRESSED * 4:
            return "ZIP Archive"
        try:
            with zipfile.ZipFile(io.BytesIO(data)) as archive:
                infos = archive.infolist()
                if len(infos) > cls.MAX_ENTRIES:
                    return "ZIP Archive"
                names = {item.filename for item in infos}
        except (zipfile.BadZipFile, OSError, ValueError):
            return "ZIP Archive"
        has_dex = any(name.lower().endswith(".dex") for name in names)
        if "AndroidManifest.xml" in names and has_dex:
            return "Android APK"
        if any(name.lower().endswith(".class") for name in names) or "META-INF/MANIFEST.MF" in names:
            return "JAR Archive"
        return "ZIP Archive"

    @classmethod
    def analyze(cls, data: bytes) -> JARReport:
        if len(data) > cls.MAX_TOTAL_UNCOMPRESSED * 4:
            raise JARFormatError("container compressed size exceeds configured limit")
        try:
            archive = zipfile.ZipFile(io.BytesIO(data))
        except (zipfile.BadZipFile, OSError) as exc:
            raise JARFormatError(f"invalid ZIP/JAR container: {exc}") from exc
        with archive:
            infos = archive.infolist()
            if len(infos) > cls.MAX_ENTRIES:
                raise JARFormatError("container entry count exceeds configured limit")
            total_uncompressed = sum(item.file_size for item in infos)
            total_compressed = sum(item.compress_size for item in infos)
            if total_uncompressed > cls.MAX_TOTAL_UNCOMPRESSED:
                raise JARFormatError("container uncompressed size exceeds configured limit")
            if any(item.file_size > cls.MAX_MEMBER_UNCOMPRESSED for item in infos):
                raise JARFormatError("container member exceeds configured uncompressed size")
            encrypted, anomalies, class_versions = [], [], []
            class_count = dex_count = 0
            manifest = None
            seen = set()
            for item in infos:
                name = item.filename
                if name in seen:
                    anomalies.append(f"duplicate member name: {name}")
                seen.add(name)
                if name.startswith("/") or re.match(r"^[A-Za-z]:", name) or ".." in name.split("/"):
                    anomalies.append(f"unsafe archive path: {name}")
                if item.flag_bits & 1:
                    encrypted.append(name)
                    continue
                if name == "META-INF/MANIFEST.MF" and item.file_size <= cls.MAX_MANIFEST_BYTES:
                    try:
                        manifest = archive.read(item).decode("utf-8", "replace")
                    except (RuntimeError, zipfile.BadZipFile) as exc:
                        raise JARFormatError(f"manifest read failed: {exc}") from exc
                if name.lower().endswith(".class"):
                    class_count += 1
                    if item.file_size >= 8:
                        try:
                            with archive.open(item) as stream:
                                header = stream.read(8)
                            if header[:4] == b"\xCA\xFE\xBA\xBE":
                                minor = int.from_bytes(header[4:6], "big")
                                major = int.from_bytes(header[6:8], "big")
                                class_versions.append(f"{major}.{minor}")
                        except (RuntimeError, zipfile.BadZipFile) as exc:
                            raise JARFormatError(f"class member read failed: {exc}") from exc
                elif name.lower().endswith(".dex"):
                    dex_count += 1
            # Stream every non-encrypted member to force CRC verification; never extract to disk.
            try:
                for item in infos:
                    if item.flag_bits & 1 or item.is_dir():
                        continue
                    consumed = 0
                    with archive.open(item) as stream:
                        while True:
                            chunk = stream.read(65536)
                            if not chunk:
                                break
                            consumed += len(chunk)
                            if consumed > cls.MAX_MEMBER_UNCOMPRESSED:
                                raise JARFormatError("member exceeded streaming size limit")
            except (RuntimeError, zipfile.BadZipFile, OSError) as exc:
                raise JARFormatError(f"member CRC/decompression validation failed: {exc}") from exc
            manifest_fields = {}
            if manifest:
                for line in manifest.splitlines():
                    if ": " in line:
                        key, value = line.split(": ", 1)
                        manifest_fields[key.lower()] = value.strip()
            if "AndroidManifest.xml" in seen and dex_count:
                fmt = "Android APK"
            elif class_count or manifest:
                fmt = "JAR Archive"
            else:
                fmt = "ZIP Archive"
            return JARReport(
                fmt, len(infos), class_count, dex_count, total_uncompressed,
                total_compressed, manifest_fields.get("manifest-version"),
                manifest_fields.get("main-class"),
                manifest_fields.get("multi-release", "").lower() == "true",
                encrypted, anomalies, sorted(set(class_versions)), "passed",
            )

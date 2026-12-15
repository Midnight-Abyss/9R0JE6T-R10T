"""
Morrow — Phase 76: Multi-Container Archive, APK/IPA, PyInstaller & Document Dropper Triage Engine
(`archive_container_triage_engine.py`)
In real-world DFIR and automated first-response triage, binaries frequently arrive wrapped inside
containers, mobile packages, or single-file bundlers. This engine provides safe, bounded, in-memory
member inspection for:
  1. Android Packages (`.apk` / `.aab` / `.jar`) — extracts and triages `classes*.dex`, `AndroidManifest.xml`,
     and native JNI libraries (`lib/arm64-v8a/*.so`, `lib/x86_64/*.so`)
  2. ZIP / IPA Containers — zip-bomb protected in-memory member extraction with format/entropy/hash triage
  3. PyInstaller Single-File Executables (`MEI\\x0c\\x0b\\x0a\\x0b\\x0e` CArchive cookie detector)
  4. Office OLE2 (`\\xD0\\xCF\\x11\\xE0`) & PDF (`/OpenAction`, `/JavaScript`, `/EmbeddedFiles`) dropper triage
"""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
import hashlib
import json
import os
import io
import ntpath
import posixpath
import re
import stat
import subprocess
import tempfile
import struct
from typing import Any, Callable, Dict, List, Optional
import zipfile
import zlib

from reverse_forge.correlation_engine import CorrelationEngine
from reverse_forge.pe_analyzer import PEAnalyzer



class _RangeBackedFile(io.RawIOBase):
    """Seekable read-only file facade backed by exact-length snapshot range reads."""
    def __init__(self, size: int, read_range: Callable[[int, int], bytes],
                 cancel_check: Optional[Callable[[], None]] = None):
        super().__init__()
        if isinstance(size, bool) or not isinstance(size, int) or size < 0:
            raise ValueError("target_size_must_be_nonnegative_integer")
        if not callable(read_range):
            raise ValueError("read_range_must_be_callable")
        self._size, self._offset = size, 0
        self._read_range, self._cancel_check = read_range, cancel_check

    def readable(self): return True
    def seekable(self): return True
    def tell(self): return self._offset

    def seek(self, offset, whence=io.SEEK_SET):
        target = offset if whence == io.SEEK_SET else self._offset + offset if whence == io.SEEK_CUR else self._size + offset if whence == io.SEEK_END else None
        if target is None or target < 0:
            raise ValueError("invalid_seek_position")
        self._offset = min(target, self._size)
        return self._offset

    def read(self, size=-1):
        if size is None or size < 0:
            size = self._size - self._offset
        if size == 0 or self._offset >= self._size:
            return b""
        if size > 4 * 1024 * 1024:
            raise ValueError("range_file_read_exceeds_4_mib")
        length = min(size, self._size - self._offset)
        if self._cancel_check is not None:
            self._cancel_check()
        result = self._read_range(self._offset, length)
        if not isinstance(result, (bytes, bytearray, memoryview)) or len(result) != length:
            raise ValueError("range_reader_returned_incorrect_length")
        self._offset += length
        return bytes(result)


@dataclass
class ContainerMemberTriage:
    member_path: str
    compressed_size: int
    uncompressed_size: int
    sha256: str
    detected_format: str
    entropy: float
    is_executable_or_bytecode: bool
    triage_notes: List[str] = field(default_factory=list)


@dataclass
class ContainerTriageReport:
    container_type: str             # ANDROID_APK, ZIP_ARCHIVE, PYINSTALLER_BUNDLE, PDF_DOCUMENT, OLE2_COMPOUND, NATIVE_BINARY
    is_container: bool
    total_members_inspected: int
    executable_payloads_count: int
    zip_bomb_blocked: bool = False
    bundler_metadata: Dict[str, Any] = field(default_factory=dict)
    suspicious_indicators: List[str] = field(default_factory=list)
    members: List[ContainerMemberTriage] = field(default_factory=list)
    android_manifest_analysis: Optional[Dict[str, Any]] = None
    android_resource_analysis: Optional[Dict[str, Any]] = None
    android_dex_analysis: Optional[List[Dict[str, Any]]] = None


class ArchiveContainerTriageEngine:
    """
    Safely inspects bounded archive members and triages nested executables and bytecode modules (`DEX`, `WASM`, `.pyc`),
    and native libraries inside ZIP/APK/JAR archives, PyInstaller bundles, OLE2 files, and PDFs.
    """

    PYINSTALLER_MAGIC = b"MEI\x0c\x0b\x0a\x0b\x0e"
    OLE2_MAGIC = b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1"
    MAX_CONTAINER_INPUT_BYTES = 256 * 1024 * 1024
    MAX_ARCHIVE_ENTRIES = 65536
    MAX_INSPECTED_MEMBERS = 128
    MAX_MEMBER_BYTES = 16 * 1024 * 1024
    MAX_TOTAL_UNCOMPRESSED_BYTES = 64 * 1024 * 1024
    MAX_COMPRESSION_RATIO = 100.0
    DECOMPRESSION_CHUNK_BYTES = 64 * 1024
    SCAN_CHUNK_BYTES = 1024 * 1024

    def __init__(self, cancel_check: Optional[Callable[[], None]] = None):
        if cancel_check is not None and not callable(cancel_check):
            raise ValueError("cancel_check must be callable")
        self.cancel_check = cancel_check

    def _checkpoint(self, cancel_check: Optional[Callable[[], None]] = None) -> None:
        check = cancel_check or self.cancel_check
        if check is not None:
            check()

    @staticmethod
    def _decode_android_manifest_native(manifest_bytes: bytes) -> Dict[str, Any]:
        # Invoke the bounded Rust CLI when available; do not substitute a Python parser.
        if len(manifest_bytes) > 16 * 1024 * 1024:
            return {"available": False, "reason": "manifest_exceeds_16_mib_limit"}
        root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        candidates = (
            os.path.join(root, "rust_core", "target", "release", "morrow-rs"),
            os.path.join(root, "rust_core", "bin", "morrow-native"),
        )
        binary = next((p for p in candidates if os.path.isfile(p) and os.access(p, os.X_OK)), None)
        if binary is None:
            return {"available": False, "reason": "native_axml_cli_unavailable"}
        path = None
        try:
            with tempfile.NamedTemporaryFile(prefix="morrow-axml-", suffix=".bin", delete=False) as handle:
                path = handle.name
                handle.write(manifest_bytes)
            result = subprocess.run(
                [binary, "axml-decode", path],
                capture_output=True,
                text=True,
                timeout=20,
                check=False,
            )
            if result.returncode != 0:
                return {
                    "available": True,
                    "valid_axml": False,
                    "error": (result.stderr or "native_axml_decode_failed")[:1000],
                }
            if len(result.stdout) > 4 * 1024 * 1024:
                return {"available": True, "valid_axml": False, "error": "native_axml_output_limit_exceeded"}
            parsed = json.loads(result.stdout)
            if (
                not isinstance(parsed, dict)
                or not isinstance(parsed.get("valid_axml"), bool)
                or not isinstance(parsed.get("permissions"), list)
                or not isinstance(parsed.get("components"), list)
            ):
                return {"available": True, "valid_axml": False, "error": "native_axml_output_schema_invalid"}
            parsed["available"] = True
            return parsed
        except (OSError, subprocess.TimeoutExpired, json.JSONDecodeError) as exc:
            return {"available": True, "valid_axml": False, "error": f"native_axml_bridge_error:{type(exc).__name__}"}
        finally:
            if path is not None:
                try:
                    os.unlink(path)
                except OSError:
                    pass

    @staticmethod
    def _analyze_android_resources_native(apk_bytes: bytes) -> Dict[str, Any]:
        # Resolve APK manifest resource references using the bounded Rust ARSC/AXML pipeline.
        if len(apk_bytes) > ArchiveContainerTriageEngine.MAX_CONTAINER_INPUT_BYTES:
            return {"available": False, "reason": "apk_exceeds_container_input_limit"}
        root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        candidates = (
            os.path.join(root, "rust_core", "target", "release", "morrow-rs"),
            os.path.join(root, "rust_core", "bin", "morrow-native"),
        )
        binary = next((p for p in candidates if os.path.isfile(p) and os.access(p, os.X_OK)), None)
        if binary is None:
            return {"available": False, "reason": "native_apk_security_cli_unavailable"}
        path = None
        try:
            with tempfile.NamedTemporaryFile(prefix="morrow-apk-security-", suffix=".apk", delete=False) as handle:
                path = handle.name
                handle.write(apk_bytes)
            result = subprocess.run(
                [binary, "apk-security", path],
                capture_output=True,
                text=True,
                timeout=45,
                check=False,
            )
            if result.returncode != 0:
                return {
                    "available": True,
                    "resource_table_valid": False,
                    "error": (result.stderr or "native_apk_security_analysis_failed")[:1000],
                }
            if len(result.stdout) > 8 * 1024 * 1024:
                return {"available": True, "resource_table_valid": False, "error": "native_apk_security_output_limit_exceeded"}
            parsed = json.loads(result.stdout)
            if (
                not isinstance(parsed, dict)
                or not isinstance(parsed.get("manifest_valid"), bool)
                or not isinstance(parsed.get("resource_table_valid"), bool)
                or not isinstance(parsed.get("resolved_resource_xml"), list)
                or not isinstance(parsed.get("dex_analysis", []), list)
            ):
                return {"available": True, "resource_table_valid": False, "error": "native_apk_security_output_schema_invalid"}
            parsed["available"] = True
            return parsed
        except (OSError, subprocess.TimeoutExpired, json.JSONDecodeError) as exc:
            return {"available": True, "resource_table_valid": False, "error": f"native_apk_security_bridge_error:{type(exc).__name__}"}
        finally:
            if path is not None:
                try:
                    os.unlink(path)
                except OSError:
                    pass

    @staticmethod
    def _member_path_warnings(member_name: str) -> List[str]:
        """Classify archive paths without rewriting or extracting untrusted names."""
        warnings: List[str] = []
        normalized = member_name.replace("\\", "/")
        drive, _ = ntpath.splitdrive(member_name)
        if normalized.startswith("/") or drive:
            warnings.append("absolute_or_drive_qualified_path")
        if any(component == ".." for component in normalized.split("/")):
            warnings.append("parent_directory_traversal")
        if any(ord(char) < 0x20 or ord(char) == 0x7F for char in member_name):
            warnings.append("control_character_in_path")
        return warnings

    @staticmethod
    def _member_triage_priority(info: zipfile.ZipInfo) -> int:
        # Prioritize Android manifests and executable payloads within bounded inspection.
        name = info.filename.replace("\\", "/").lower()
        if name == "androidmanifest.xml":
            return 0
        if name.endswith(".dex"):
            return 1
        if name.startswith("lib/") and name.endswith(".so"):
            return 2
        if name.endswith((".so", ".dll", ".dylib", ".exe", ".wasm", ".pyc", ".class")):
            return 3
        if name.endswith((".sh", ".py", ".js", ".html", ".xml", ".json", ".lua", ".jar")):
            return 4
        return 10

    def _count_occurrences(
        self,
        data: bytes,
        needle: bytes,
        cancel_check: Optional[Callable[[], None]] = None,
    ) -> int:
        if not needle:
            return 0
        count = 0
        overlap = b""
        for offset in range(0, len(data), self.SCAN_CHUNK_BYTES):
            self._checkpoint(cancel_check)
            chunk = overlap + data[offset:offset + self.SCAN_CHUNK_BYTES]
            count += chunk.count(needle)
            overlap = chunk[-(len(needle) - 1):] if len(needle) > 1 else b""
        return count

    @staticmethod
    def _declared_zip_entry_count(data: Any) -> Optional[int]:
        """Read ZIP EOCD metadata with bounded seeks from bytes or a file facade."""
        source = io.BytesIO(data) if isinstance(data, (bytes, bytearray, memoryview)) else data
        try:
            end = source.seek(0, io.SEEK_END)
            tail_size = min(end, 65577)
            source.seek(end - tail_size)
            tail = source.read(tail_size)
            local = tail.rfind(b"PK\x05\x06")
            if local < 0 or local + 22 > len(tail):
                return None
            eocd = end - tail_size + local
            entries = struct.unpack_from("<H", tail, local + 10)[0]
            if entries != 0xFFFF:
                return entries
            if eocd < 20:
                return None
            source.seek(eocd - 20)
            locator = source.read(20)
            if len(locator) != 20 or locator[:4] != b"PK\x06\x07":
                return None
            zip64 = struct.unpack_from("<Q", locator, 8)[0]
            if zip64 > end - 56:
                return None
            source.seek(zip64)
            record = source.read(56)
            if len(record) != 56 or record[:4] != b"PK\x06\x06":
                return None
            return struct.unpack_from("<Q", record, 32)[0]
        except (OSError, ValueError, struct.error):
            return None

    def triage_container_range(
        self, read_range: Callable[[int, int], bytes], target_size: int,
        cancel_check: Optional[Callable[[], None]] = None,
    ) -> ContainerTriageReport:
        """Triage ZIP/APK through a seekable range facade without loading the archive."""
        if isinstance(target_size, bool) or not isinstance(target_size, int) or target_size < 0:
            raise ValueError("target_size_must_be_nonnegative_integer")
        if not callable(read_range):
            raise ValueError("read_range_must_be_callable")
        check = cancel_check or self.cancel_check
        if target_size > self.MAX_CONTAINER_INPUT_BYTES:
            return ContainerTriageReport(
                container_type="INPUT_BUDGET_EXCEEDED", is_container=False,
                total_members_inspected=0, executable_payloads_count=0,
                suspicious_indicators=["Range-backed container exceeds input byte budget"],
            )
        prefix_len = min(8, target_size)
        prefix = read_range(0, prefix_len) if prefix_len else b""
        if not isinstance(prefix, (bytes, bytearray, memoryview)) or len(prefix) != prefix_len:
            raise ValueError("range_reader_returned_incorrect_length")
        self._checkpoint(check)
        if bytes(prefix[:4]) != b"PK\x03\x04":
            return ContainerTriageReport(
                container_type="UNSUPPORTED_RANGE_CONTAINER", is_container=False,
                total_members_inspected=0, executable_payloads_count=0,
                suspicious_indicators=["Range-backed triage currently supports ZIP/APK only; no full-image fallback was attempted"],
                bundler_metadata={"analysis_complete": False, "target_size": target_size},
            )
        ranged = _RangeBackedFile(target_size, read_range, check)
        return self._triage_zip_or_apk(ranged, check)

    def triage_container(
        self,
        data: bytes,
        cancel_check: Optional[Callable[[], None]] = None,
    ) -> ContainerTriageReport:
        if cancel_check is not None and not callable(cancel_check):
            raise ValueError("cancel_check must be callable")
        check = cancel_check or self.cancel_check
        self._checkpoint(check)

        if len(data) > self.MAX_CONTAINER_INPUT_BYTES:
            return ContainerTriageReport(
                container_type="INPUT_BUDGET_EXCEEDED",
                is_container=False,
                total_members_inspected=0,
                executable_payloads_count=0,
                zip_bomb_blocked=False,
                suspicious_indicators=[
                    f"Container triage skipped: input size {len(data)} exceeds "
                    f"{self.MAX_CONTAINER_INPUT_BYTES} byte budget"
                ],
            )

        pyinst_pos = data.rfind(self.PYINSTALLER_MAGIC, max(0, len(data) - 4096))
        if pyinst_pos != -1:
            self._checkpoint(check)
            return self._triage_pyinstaller(data, pyinst_pos)

        if len(data) >= 4 and data[:4] == b"PK\x03\x04":
            return self._triage_zip_or_apk(data, check)

        if data[:5] == b"%PDF-":
            return self._triage_pdf(data, check)

        if len(data) >= 8 and data[:8] == self.OLE2_MAGIC:
            return self._triage_ole2(data, check)

        self._checkpoint(check)
        fmt = CorrelationEngine().identify_format(data)
        self._checkpoint(check)
        return ContainerTriageReport(
            container_type=f"NATIVE_{fmt.upper().replace(' ', '_')}",
            is_container=False,
            total_members_inspected=0,
            executable_payloads_count=1 if fmt != "Unknown" else 0,
        )

    def _triage_zip_or_apk(
        self,
        data: Any,
        cancel_check: Optional[Callable[[], None]] = None,
    ) -> ContainerTriageReport:
        members_out: List[ContainerMemberTriage] = []
        indicators: List[str] = []
        is_apk = False
        has_manifest = False
        manifest_payload: Optional[bytes] = None
        dex_count = 0
        jni_libs: List[str] = []
        exec_count = 0
        total_uncompressed = 0
        unsafe_member_paths = 0
        symlink_members = 0
        special_file_members = 0
        duplicate_member_paths = 0
        casefold_collisions = 0
        encrypted_members = 0
        member_read_errors = 0
        inspection_truncated = False
        seen_member_paths: Dict[str, int] = {}
        seen_member_records: Dict[str, Optional[ContainerMemberTriage]] = {}
        seen_casefold_paths: Dict[str, int] = {}
        archive_structure_errors = False
        bomb_blocked = False
        ce = CorrelationEngine()

        try:
            declared_entries = self._declared_zip_entry_count(data)
            if declared_entries is not None and declared_entries > self.MAX_ARCHIVE_ENTRIES:
                return ContainerTriageReport(
                    container_type="ZIP_ARCHIVE",
                    is_container=True,
                    total_members_inspected=0,
                    executable_payloads_count=0,
                    zip_bomb_blocked=True,
                    suspicious_indicators=[
                        f"Blocked ZIP central directory with {declared_entries} entries; "
                        f"limit is {self.MAX_ARCHIVE_ENTRIES}"
                    ],
                )

            self._checkpoint(cancel_check)
            source = data if hasattr(data, "seek") and hasattr(data, "read") else io.BytesIO(data)
            source.seek(0)
            with zipfile.ZipFile(source, "r") as zf:
                infos = zf.infolist()
                self._checkpoint(cancel_check)
                if len(infos) > self.MAX_ARCHIVE_ENTRIES:
                    return ContainerTriageReport(
                        container_type="ZIP_ARCHIVE",
                        is_container=True,
                        total_members_inspected=0,
                        executable_payloads_count=0,
                        zip_bomb_blocked=True,
                        suspicious_indicators=[
                            f"Blocked ZIP central directory with {len(infos)} entries; "
                            f"limit is {self.MAX_ARCHIVE_ENTRIES}"
                        ],
                    )
                if len(infos) > self.MAX_INSPECTED_MEMBERS:
                    inspection_truncated = True
                    indicators.append(
                        f"Archive inspection capped at {self.MAX_INSPECTED_MEMBERS} members"
                    )

                prioritized_infos = sorted(
                    enumerate(infos),
                    key=lambda item: (self._member_triage_priority(item[1]), item[0]),
                )
                for _, info in prioritized_infos[:self.MAX_INSPECTED_MEMBERS]:
                    self._checkpoint(cancel_check)
                    if not info.filename:
                        indicators.append("Skipped ZIP member with an empty filename")
                        continue

                    original_name = info.filename
                    normalized_name = original_name.replace("\\", "/")
                    canonical_name = posixpath.normpath(normalized_name)
                    path_key = canonical_name
                    casefold_key = canonical_name.casefold()
                    member_notes: List[str] = self._member_path_warnings(original_name)
                    if member_notes:
                        unsafe_member_paths += 1
                        indicators.append(
                            f"Archive member path risk in '{original_name[:1024]}': "
                            + ", ".join(member_notes)
                        )
                    if path_key in seen_member_paths:
                        duplicate_member_paths += 1
                        member_notes.append("duplicate_member_path")
                        prior_record = seen_member_records.get(path_key)
                        if prior_record is not None:
                            prior_record.triage_notes.append("duplicate_member_path")
                        indicators.append(
                            f"Duplicate archive member path: '{original_name[:1024]}'"
                        )
                    else:
                        seen_member_paths[path_key] = len(members_out)
                        seen_member_records[path_key] = None
                    if casefold_key in seen_casefold_paths and path_key != seen_casefold_paths[casefold_key]:
                        casefold_collisions += 1
                        member_notes.append("case_insensitive_path_collision")
                        prior_record = seen_member_records.get(seen_casefold_paths[casefold_key])
                        if prior_record is not None:
                            prior_record.triage_notes.append("case_insensitive_path_collision")
                        indicators.append(
                            f"Case-insensitive archive path collision: '{original_name[:1024]}'"
                        )
                    else:
                        seen_casefold_paths.setdefault(casefold_key, path_key)

                    unix_mode = (info.external_attr >> 16) & 0xFFFF
                    unix_type = stat.S_IFMT(unix_mode)
                    is_symlink = unix_type == stat.S_IFLNK
                    is_special = unix_type not in (0, stat.S_IFREG, stat.S_IFDIR, stat.S_IFLNK)
                    is_reparse_point = bool(info.external_attr & 0x400)
                    if is_symlink:
                        symlink_members += 1
                        member_notes.append("symlink_member")
                        indicators.append(f"Archive contains symlink member: '{original_name[:1024]}'")
                    if is_special or is_reparse_point:
                        special_file_members += 1
                        member_notes.append("special_or_reparse_member")
                        indicators.append(
                            f"Archive contains special/reparse member: '{original_name[:1024]}'"
                        )
                    if info.is_dir():
                        continue
                    if info.flag_bits & 0x1:
                        encrypted_members += 1
                        indicators.append(
                            f"Skipped encrypted archive member '{original_name[:1024]}'; "
                            "content cannot be inspected without credentials"
                        )
                        continue
                    comp_sz = max(1, info.compress_size)
                    uncomp_sz = max(0, info.file_size)
                    ratio = uncomp_sz / comp_sz
                    member_name = info.filename[:1024]

                    if (
                        ratio > self.MAX_COMPRESSION_RATIO
                        or uncomp_sz > self.MAX_MEMBER_BYTES
                        or (total_uncompressed + uncomp_sz) > self.MAX_TOTAL_UNCOMPRESSED_BYTES
                    ):
                        bomb_blocked = True
                        indicators.append(
                            f"Blocked potential zip-bomb member '{member_name}' "
                            f"(ratio={ratio:.1f}x, size={uncomp_sz})"
                        )
                        continue

                    member_buffer = io.BytesIO()
                    actual_size = 0
                    member_budget_exceeded = False
                    try:
                        with zf.open(info, "r") as member_stream:
                            while True:
                                self._checkpoint(cancel_check)
                                chunk = member_stream.read(self.DECOMPRESSION_CHUNK_BYTES)
                                if not chunk:
                                    break
                                actual_size += len(chunk)
                                if (
                                    actual_size > self.MAX_MEMBER_BYTES
                                    or total_uncompressed + actual_size > self.MAX_TOTAL_UNCOMPRESSED_BYTES
                                ):
                                    member_budget_exceeded = True
                                    break
                                member_buffer.write(chunk)
                    except (zipfile.BadZipFile, EOFError, OSError, RuntimeError, zlib.error) as exc:
                        member_read_errors += 1
                        indicators.append(
                            f"Failed to inspect archive member '{member_name}': "
                            f"{type(exc).__name__}: {str(exc)[:240]}"
                        )
                        continue

                    if member_budget_exceeded:
                        bomb_blocked = True
                        indicators.append(
                            f"Stopped decompression of '{member_name}' after a byte budget was exceeded"
                        )
                        continue
                    if actual_size != uncomp_sz:
                        bomb_blocked = True
                        indicators.append(
                            f"Skipped '{member_name}' because declared and actual sizes differ"
                        )
                        continue
                    actual_ratio = actual_size / comp_sz
                    if actual_ratio > self.MAX_COMPRESSION_RATIO:
                        bomb_blocked = True
                        indicators.append(
                            f"Skipped '{member_name}' because actual compression ratio "
                            f"{actual_ratio:.1f}x exceeds the limit"
                        )
                        continue

                    raw_member = member_buffer.getvalue()
                    total_uncompressed += actual_size
                    sha = hashlib.sha256(raw_member).hexdigest()
                    ent = PEAnalyzer.calculate_entropy(raw_member)
                    fmt = ce.identify_format(raw_member)

                    notes: List[str] = list(member_notes)
                    fname_lower = info.filename.lower()
                    if fname_lower == "androidmanifest.xml":
                        has_manifest = True
                        manifest_payload = raw_member
                        is_apk = True
                        notes.append("Android binary XML manifest")
                    if fname_lower.endswith(".dex") or fmt == "Android DEX":
                        is_apk = True
                        dex_count += 1
                        notes.append(f"Dalvik Executable #{dex_count}")
                    if fname_lower.startswith("lib/") and fname_lower.endswith(".so"):
                        is_apk = True
                        jni_libs.append(member_name)
                        notes.append("Native JNI shared library")

                    is_exec = fmt in ("PE", "ELF", "Mach-O", "Android DEX", "WASM", "JVM Class") or fname_lower.endswith(
                        (".exe", ".dll", ".so", ".dylib", ".dex", ".wasm", ".pyc", ".ps1", ".vbs", ".bat", ".sh")
                    )
                    if is_exec:
                        exec_count += 1

                    member_record = ContainerMemberTriage(
                        member_path=member_name,
                        compressed_size=info.compress_size,
                        uncompressed_size=actual_size,
                        sha256=sha,
                        detected_format=fmt,
                        entropy=ent,
                        is_executable_or_bytecode=is_exec,
                        triage_notes=notes,
                    )
                    members_out.append(member_record)
                    if path_key in seen_member_records and seen_member_records[path_key] is None:
                        seen_member_records[path_key] = member_record
        except (zipfile.BadZipFile, zipfile.LargeZipFile, EOFError, OSError, ValueError, RuntimeError, struct.error, zlib.error) as exc:
            archive_structure_errors = True
            indicators.append(f"Malformed ZIP structure: {type(exc).__name__}: {str(exc)[:240]}")

        c_type = "ANDROID_APK" if is_apk else "ZIP_ARCHIVE"
        if is_apk and jni_libs:
            indicators.append(f"APK bundles {len(jni_libs)} native JNI library payload(s): {', '.join(jni_libs[:5])}")

        manifest_analysis = (
            self._decode_android_manifest_native(manifest_payload)
            if manifest_payload is not None
            else None
        )
        resource_analysis = (
            self._analyze_android_resources_native(data)
            if is_apk and manifest_payload is not None
            else None
        )
        dex_analysis = (
            resource_analysis.get("dex_analysis", [])
            if isinstance(resource_analysis, dict) and isinstance(resource_analysis.get("dex_analysis", []), list)
            else []
        )
        valid_dex_analysis = [item for item in dex_analysis if isinstance(item, dict) and item.get("valid") is True]
        return ContainerTriageReport(
            container_type=c_type,
            is_container=True,
            total_members_inspected=len(members_out),
            executable_payloads_count=exec_count,
            zip_bomb_blocked=bomb_blocked,
            bundler_metadata={
                "has_android_manifest": has_manifest,
                "android_manifest_valid_axml": (
                    manifest_analysis.get("valid_axml") if manifest_analysis is not None else None
                ),
                "android_resource_table_valid": (
                    resource_analysis.get("resource_table_valid") if resource_analysis is not None else None
                ),
                "android_resource_xml_files_resolved": (
                    sum(1 for item in resource_analysis.get("resolved_resource_xml", []) if item.get("status") == "decoded")
                    if resource_analysis is not None else 0
                ),
                "dex_files_count": dex_count,
                "dex_files_analyzed": len(dex_analysis),
                "dex_files_valid": len(valid_dex_analysis),
                "dex_defined_methods": sum(int(item.get("defined_methods", 0) or 0) for item in valid_dex_analysis),
                "dex_code_items": sum(int(item.get("code_items", 0) or 0) for item in valid_dex_analysis),
                "dex_decoded_instructions": sum(int(item.get("decoded_instructions", 0) or 0) for item in valid_dex_analysis),
                "dex_basic_blocks": sum(int(item.get("basic_blocks", 0) or 0) for item in valid_dex_analysis),
                "dex_cfg_edges": sum(int(item.get("cfg_edges", 0) or 0) for item in valid_dex_analysis),
                "dex_switch_targets": sum(int(item.get("switch_targets", 0) or 0) for item in valid_dex_analysis),
                "dex_exception_edges": sum(int(item.get("exception_edges", 0) or 0) for item in valid_dex_analysis),
                "dex_invoke_references": sum(int(item.get("invoke_references", 0) or 0) for item in valid_dex_analysis),
                "dex_register_definitions": sum(int(item.get("register_definitions", 0) or 0) for item in valid_dex_analysis),
                "dex_register_uses": sum(int(item.get("register_uses", 0) or 0) for item in valid_dex_analysis),
                "dex_resolved_register_uses": sum(int(item.get("resolved_register_uses", 0) or 0) for item in valid_dex_analysis),
                "dex_register_flow_mode": "lexical_linear_not_ssa",
                "dex_security_api_calls": sorted({
                    name for item in valid_dex_analysis
                    for name in item.get("security_api_calls", [])
                    if isinstance(name, str)
                })[:256],
                "android_patching": {
                    "status": "analysis_only",
                    "patching_supported": False,
                    "patch_applied": False,
                    "input_mutated": False,
                    "accepted_gates": 0,
                    "required_gates": 8,
                    "blockers": [
                        "dex_assembler_and_method_rewriter_missing",
                        "register_branch_and_payload_relocation_missing",
                        "try_catch_and_debug_metadata_rewrite_missing",
                        "binary_manifest_and_resource_table_writer_missing",
                        "deterministic_apk_rebuild_and_zipalign_missing",
                        "official_apksigner_sign_and_signature_verification_missing",
                        "patch_provenance_hashes_and_rollback_missing",
                        "android_runtime_install_and_regression_validation_missing",
                    ],
                },
                "native_jni_libraries": jni_libs,
                "archive_entries_declared": self._declared_zip_entry_count(data),
                "archive_entries_inspected": len(members_out),
                "unsafe_member_paths_count": unsafe_member_paths,
                "symlink_members_count": symlink_members,
                "special_file_members_count": special_file_members,
                "duplicate_member_paths_count": duplicate_member_paths,
                "case_insensitive_path_collisions_count": casefold_collisions,
                "encrypted_members_count": encrypted_members,
                "member_read_errors_count": member_read_errors,
                "inspection_truncated": inspection_truncated,
                "archive_structure_errors": archive_structure_errors,
                "analysis_complete": not (
                    bomb_blocked or encrypted_members or member_read_errors or inspection_truncated or archive_structure_errors
                ),
                "total_uncompressed_bytes": total_uncompressed,
            },
            suspicious_indicators=indicators,
            members=members_out,
            android_manifest_analysis=manifest_analysis,
            android_resource_analysis=resource_analysis,
            android_dex_analysis=dex_analysis,
        )

    def _triage_pyinstaller(self, data: bytes, cookie_offset: int) -> ContainerTriageReport:
        py_ver = "Python 3.x"
        if cookie_offset + 24 <= len(data):
            _, _, _, py_vers_raw = struct.unpack_from("!8siii", data, cookie_offset)
            if 300 <= py_vers_raw <= 399:
                py_ver = f"Python {py_vers_raw // 100}.{py_vers_raw % 100}"
            elif 30 <= py_vers_raw <= 39:
                py_ver = f"Python {py_vers_raw // 10}.{py_vers_raw % 10}"

        # Extract embedded module names near PyInstaller table of contents
        mod_names = [
            m.group(0).decode("ascii", errors="ignore")
            for m in re.finditer(rb"[a-zA-Z0-9_]{3,40}\.pyc?", data[max(0, cookie_offset - 4096) : cookie_offset + 512])
        ]
        return ContainerTriageReport(
            container_type="PYINSTALLER_BUNDLE",
            is_container=True,
            total_members_inspected=len(mod_names) or 1,
            executable_payloads_count=len(mod_names) or 1,
            bundler_metadata={
                "cookie_offset": hex(cookie_offset),
                "python_version": py_ver,
                "embedded_modules": list(dict.fromkeys(mod_names))[:20],
            },
            suspicious_indicators=[
                f"PyInstaller CArchive ('MEI') detected at offset {hex(cookie_offset)} ({py_ver})"
            ],
        )

    def _triage_pdf(
        self,
        data: bytes,
        cancel_check: Optional[Callable[[], None]] = None,
    ) -> ContainerTriageReport:
        indicators: List[str] = []
        for tag in (
            b"/OpenAction", b"/AA", b"/JavaScript", b"/JS",
            b"/Launch", b"/EmbeddedFiles", b"/RichMedia",
        ):
            cnt = self._count_occurrences(data, tag, cancel_check)
            if cnt > 0:
                indicators.append(f"PDF contains {cnt} '{tag.decode('ascii')}' directive(s)")
        return ContainerTriageReport(
            container_type="PDF_DOCUMENT",
            is_container=True,
            total_members_inspected=1,
            executable_payloads_count=1 if indicators else 0,
            suspicious_indicators=indicators,
        )

    def _triage_ole2(
        self,
        data: bytes,
        cancel_check: Optional[Callable[[], None]] = None,
    ) -> ContainerTriageReport:
        indicators: List[str] = []
        has_vba = self._count_occurrences(data, b"VBA", cancel_check) > 0
        has_vba_name = self._count_occurrences(data, b"Attribute VB_Name", cancel_check) > 0
        if has_vba or has_vba_name:
            indicators.append("OLE2 Compound Document contains embedded VBA Macro stream")
        has_summary = self._count_occurrences(data, b"SummaryInformation", cancel_check) > 0
        has_msi = self._count_occurrences(data, b"MSI", cancel_check) > 0
        if has_summary and has_msi:
            indicators.append("Windows Installer (MSI) OLE2 package detected")
        return ContainerTriageReport(
            container_type="OLE2_COMPOUND",
            is_container=True,
            total_members_inspected=1,
            executable_payloads_count=1 if indicators else 0,
            suspicious_indicators=indicators,
        )

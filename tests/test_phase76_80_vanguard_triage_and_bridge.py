"""
Morrow — Phases 76–80 (`v13.0.0-vanguard`) Comprehensive Test Suite
Verifies the Strategic Layer-1 Triage & Layer-2 Bridge Architecture:
  - Phase 76: Multi-Container Archive, APK/IPA, PyInstaller (`MEI`) & Document Dropper Triage (`ArchiveContainerTriageEngine`)
  - Phase 77: Automated YARA Rule, SIGMA YAML & STIX 2.1 Threat-Intel Generator (`YaraSigmaIOCGenerator`)
  - Phase 78: Universal Layer-1 -> Layer-2 Bridge Exporter for IDA Pro, Ghidra, Binary Ninja & x64dbg (`Tier2BridgeExporter`)
  - Phase 79: Synthetic Windows TEB/PEB/LDR Memory & Scaled-Index Addressing in `DeterministicCPUEmulator`
  - Phase 80: Web Studio (`/api/yara`, `/api/bridge`, `/api/container`) & CLI/REPL (`13.0.0-vanguard`, 80 Phases, 71 Engines)
"""

import io
import json
import os
import random
import socketserver
import struct
import subprocess
import sys
import tempfile
import threading
import urllib.request
import unittest
from unittest.mock import patch
import zipfile

from reverse_forge.archive_container_triage_engine import ArchiveContainerTriageEngine
from reverse_forge.analysis_orchestrator import AnalysisCancelled
from reverse_forge.yara_sigma_ioc_generator import YaraSigmaIOCGenerator
from reverse_forge.tier2_bridge_exporter import Tier2BridgeExporter
from reverse_forge.cpu_emulator_engine import DeterministicCPUEmulator
from reverse_forge.binary_intel_engine import BinaryIntelEngine
from reverse_forge.gui_server import GUIWorkbenchHandler


class TestPhase76ArchiveContainerTriageEngine(unittest.TestCase):
    def test_native_axml_manifest_is_included_in_apk_triage_report(self):
        root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        native_cli = os.path.join(root, "rust_core", "target", "release", "morrow-rs")
        if not os.path.isfile(native_cli):
            self.skipTest("native Rust CLI is not built in this test environment")

        def chunk(kind, body):
            header_size = 28 if kind == 1 else (16 if 0x0100 <= kind <= 0x0104 else 8)
            return struct.pack("<HHI", kind, header_size, 8 + len(body)) + body

        strings = [
            "manifest", "uses-permission", "name", "android.permission.INTERNET",
            "http://schemas.android.com/apk/res/android",
        ]
        offsets, payload = [], b""
        for value in strings:
            raw = value.encode("utf-8")
            offsets.append(len(payload))
            payload += bytes([len(value), len(raw)]) + raw + b"\x00"
        pool_body = struct.pack("<IIIII", 5, 0, 0x100, 48, 0)
        pool_body += b"".join(struct.pack("<I", offset) for offset in offsets) + payload
        while (8 + len(pool_body)) % 4:
            pool_body += b"\x00"
        pool = chunk(1, pool_body)

        def start_element(name_index, attributes=()):
            node = struct.pack(
                "<IIIIHHH", 1, 0xFFFFFFFF, 0xFFFFFFFF, name_index, 20, 20, len(attributes)
            ) + bytes(6)
            for namespace, attr_name, raw_value, value_type, value in attributes:
                node += struct.pack(
                    "<IIIHBBI", namespace, attr_name, raw_value, 8, 0, value_type, value
                )
            return chunk(0x0102, node)

        def end_element(name_index):
            node = struct.pack("<IIII", 1, 0xFFFFFFFF, 0xFFFFFFFF, name_index)
            return chunk(0x0103, node)

        body = pool
        body += start_element(0)
        body += start_element(1, [(4, 2, 3, 0x03, 3)])
        body += end_element(1)
        body += end_element(0)
        manifest = chunk(3, body)

        apk = io.BytesIO()
        with zipfile.ZipFile(apk, "w", zipfile.ZIP_DEFLATED) as zf:
            zf.writestr("AndroidManifest.xml", manifest)
        report = ArchiveContainerTriageEngine().triage_container(apk.getvalue())
        self.assertEqual(report.container_type, "ANDROID_APK")
        self.assertTrue(report.android_manifest_analysis["available"])
        self.assertTrue(report.android_manifest_analysis["valid_axml"])
        self.assertEqual(
            report.android_manifest_analysis["permissions"],
            ["android.permission.INTERNET"],
        )
        self.assertEqual(report.android_manifest_analysis["component_exposure"], [])
        self.assertTrue(report.bundler_metadata["android_manifest_valid_axml"])

    def test_android_apk_dex_and_native_jni_triage(self):
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
            zf.writestr("AndroidManifest.xml", b"\x03\x00\x08\x00" + b"manifest" * 8)
            zf.writestr("classes.dex", b"dex\n035\x00" + b"\x00" * 64)
            zf.writestr("lib/arm64-v8a/libcrypto_jni.so", b"\x7fELF\x02\x01\x01" + b"\x00" * 64)

        rep = ArchiveContainerTriageEngine().triage_container(buf.getvalue())
        self.assertEqual(rep.container_type, "ANDROID_APK")
        self.assertTrue(rep.is_container)
        self.assertEqual(rep.bundler_metadata["dex_files_count"], 1)
        self.assertEqual(rep.bundler_metadata["dex_invoke_references"], 0)
        self.assertEqual(rep.bundler_metadata["dex_security_api_calls"], [])
        self.assertEqual(rep.bundler_metadata["dex_register_definitions"], 0)
        self.assertEqual(rep.bundler_metadata["dex_register_uses"], 0)
        self.assertEqual(rep.bundler_metadata["dex_resolved_register_uses"], 0)
        self.assertEqual(rep.bundler_metadata["dex_register_flow_mode"], "lexical_linear_not_ssa")
        patching = rep.bundler_metadata["android_patching"]
        self.assertEqual(patching["status"], "analysis_only")
        self.assertFalse(patching["patching_supported"])
        self.assertFalse(patching["patch_applied"])
        self.assertFalse(patching["input_mutated"])
        self.assertEqual(patching["accepted_gates"], 0)
        self.assertEqual(patching["required_gates"], 8)
        self.assertEqual(len(patching["blockers"]), 8)
        self.assertIn("lib/arm64-v8a/libcrypto_jni.so", rep.bundler_metadata["native_jni_libraries"])
        self.assertGreaterEqual(rep.executable_payloads_count, 2)

    def test_range_backed_zip_triage_uses_bounded_reads_without_archive_materialization(self):
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
            zf.writestr("payload.exe", b"MZ" + random.Random(0x4D4F5252).randbytes(128 * 1024))
            zf.writestr("notes.txt", b"safe notes")
        archive = buf.getvalue()
        self.assertGreater(len(archive), 65577)  # Keep ZIP EOCD tail reads smaller than the archive.
        reads = []

        def read_range(offset, length):
            reads.append((offset, length))
            return archive[offset:offset + length]

        report = ArchiveContainerTriageEngine().triage_container_range(
            read_range, len(archive),
        )
        self.assertEqual(report.container_type, "ZIP_ARCHIVE")
        self.assertEqual(report.total_members_inspected, 2)
        self.assertTrue(any(member.member_path == "payload.exe" for member in report.members))
        self.assertTrue(reads)
        self.assertTrue(all(0 <= offset <= len(archive) and 0 <= length <= 4 * 1024 * 1024 for offset, length in reads))
        self.assertFalse(any(length == len(archive) and offset == 0 for offset, length in reads))

    def test_range_backed_zip_triage_rejects_short_range_reads(self):
        with self.assertRaisesRegex(ValueError, "range_reader_returned_incorrect_length"):
            ArchiveContainerTriageEngine().triage_container_range(
                lambda offset, length: b"", 100,
            )

    def test_zip_empty_member_name_is_skipped_without_crashing(self):
        from reverse_forge.parser_fuzz_harness import _empty_filename_zip_bytes

        raw_zip = _empty_filename_zip_bytes(b"empty-name-regression-payload")
        with zipfile.ZipFile(io.BytesIO(raw_zip), "r") as zf:
            self.assertEqual(zf.infolist()[0].filename, "")

        report = ArchiveContainerTriageEngine().triage_container(raw_zip)
        self.assertEqual(report.total_members_inspected, 0)
        self.assertTrue(
            any("empty filename" in item.lower() for item in report.suspicious_indicators)
        )

    def test_zip_member_decompression_honors_cooperative_cancellation(self):
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
            zf.writestr("payload.bin", os.urandom(512 * 1024))
        calls = {"count": 0}

        def cancel_during_member_read():
            calls["count"] += 1
            if calls["count"] >= 5:
                raise AnalysisCancelled("archive_member_read_cancelled")

        with self.assertRaisesRegex(AnalysisCancelled, "archive_member_read_cancelled"):
            ArchiveContainerTriageEngine().triage_container(
                buf.getvalue(),
                cancel_check=cancel_during_member_read,
            )
        self.assertGreaterEqual(calls["count"], 5)

    def test_archive_entry_count_budget_fails_closed(self):
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
            zf.writestr("one.txt", b"one")
            zf.writestr("two.txt", b"two")

        with patch.object(ArchiveContainerTriageEngine, "MAX_ARCHIVE_ENTRIES", 1):
            report = ArchiveContainerTriageEngine().triage_container(buf.getvalue())
        self.assertTrue(report.zip_bomb_blocked)
        self.assertEqual(report.total_members_inspected, 0)
        self.assertTrue(any("central directory" in item for item in report.suspicious_indicators))

    def test_large_android_package_prioritizes_manifest_dex_and_native_libraries(self):
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w", zipfile.ZIP_STORED) as zf:
            for i in range(4100):
                zf.writestr(f"assets/resource-{i:05d}.bin", b"r")
            zf.writestr("AndroidManifest.xml", b"binary-manifest-placeholder")
            zf.writestr("classes.dex", b"dex\n035\x00" + b"\x00" * 64)
            zf.writestr("lib/arm64-v8a/libsample.so", b"\x7fELF\x02\x01\x01" + b"\x00" * 64)

        report = ArchiveContainerTriageEngine().triage_container(buf.getvalue())
        self.assertEqual(report.container_type, "ANDROID_APK")
        self.assertEqual(report.bundler_metadata["archive_entries_declared"], 4103)
        self.assertEqual(report.bundler_metadata["dex_files_count"], 1)
        self.assertIn(
            "lib/arm64-v8a/libsample.so",
            report.bundler_metadata["native_jni_libraries"],
        )
        self.assertTrue(report.bundler_metadata["inspection_truncated"])
        self.assertFalse(report.bundler_metadata["analysis_complete"])
        self.assertLessEqual(report.total_members_inspected, 128)

    def test_zip_member_path_risks_are_reported_without_rewriting_names(self):
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w", zipfile.ZIP_STORED) as zf:
            zf.writestr("../escape.txt", b"parent traversal")
            zf.writestr("C:\\Windows\\payload.dll", b"drive qualified")
            zf.writestr("safe/normal.bin", b"ordinary member")

        report = ArchiveContainerTriageEngine().triage_container(buf.getvalue())
        self.assertEqual(report.bundler_metadata["unsafe_member_paths_count"], 2)
        by_name = {member.member_path: member for member in report.members}
        self.assertIn("parent_directory_traversal", by_name["../escape.txt"].triage_notes)
        self.assertIn(
            "absolute_or_drive_qualified_path",
            by_name["C:\\Windows\\payload.dll"].triage_notes,
        )
        self.assertEqual(by_name["safe/normal.bin"].triage_notes, [])
        self.assertTrue(
            any("Archive member path risk" in item for item in report.suspicious_indicators)
        )

    def test_zip_member_control_characters_are_reported(self):
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w", zipfile.ZIP_STORED) as zf:
            zf.writestr("safe/\x01payload.bin", b"control character")

        report = ArchiveContainerTriageEngine().triage_container(buf.getvalue())
        self.assertEqual(report.bundler_metadata["unsafe_member_paths_count"], 1)
        self.assertIn(
            "control_character_in_path",
            report.members[0].triage_notes,
        )

    def test_zip_symlink_and_special_file_metadata_are_flagged(self):
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w", zipfile.ZIP_STORED) as zf:
            symlink = zipfile.ZipInfo("link-to-payload")
            symlink.create_system = 3
            symlink.external_attr = (0o120777 << 16)
            zf.writestr(symlink, b"../payload")
            special = zipfile.ZipInfo("device-node")
            special.create_system = 3
            special.external_attr = (0o020600 << 16)
            zf.writestr(special, b"device metadata")

        report = ArchiveContainerTriageEngine().triage_container(buf.getvalue())
        self.assertEqual(report.bundler_metadata["symlink_members_count"], 1)
        self.assertEqual(report.bundler_metadata["special_file_members_count"], 1)
        by_name = {member.member_path: member for member in report.members}
        self.assertIn("symlink_member", by_name["link-to-payload"].triage_notes)
        self.assertIn("special_or_reparse_member", by_name["device-node"].triage_notes)

    def test_zip_duplicate_and_casefold_collision_paths_are_flagged(self):
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w", zipfile.ZIP_STORED) as zf:
            zf.writestr("same.bin", b"first")
            zf.writestr("same.bin", b"second")
            zf.writestr("Config/Settings.ini", b"upper")
            zf.writestr("config/settings.ini", b"lower")

        report = ArchiveContainerTriageEngine().triage_container(buf.getvalue())
        self.assertEqual(report.bundler_metadata["duplicate_member_paths_count"], 1)
        self.assertEqual(report.bundler_metadata["case_insensitive_path_collisions_count"], 1)
        by_name = {member.member_path: member for member in report.members}
        self.assertIn("duplicate_member_path", by_name["same.bin"].triage_notes)
        self.assertIn(
            "case_insensitive_path_collision",
            by_name["config/settings.ini"].triage_notes,
        )

    def test_zip_encrypted_member_is_reported_as_uninspected(self):
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w", zipfile.ZIP_STORED) as zf:
            zf.writestr("locked.bin", b"secret-payload")
            zf.writestr("visible.bin", b"public-payload")
        raw = bytearray(buf.getvalue())
        with zipfile.ZipFile(io.BytesIO(raw), "r") as zf:
            info = zf.getinfo("locked.bin")
            central = raw.find(b"PK\x01\x02", info.header_offset)
            self.assertGreaterEqual(central, 0)
            flags = struct.unpack_from("<H", raw, central + 8)[0]
            struct.pack_into("<H", raw, central + 8, flags | 0x1)
        report = ArchiveContainerTriageEngine().triage_container(bytes(raw))
        self.assertEqual(report.bundler_metadata["encrypted_members_count"], 1)
        self.assertFalse(report.bundler_metadata["analysis_complete"])
        self.assertEqual([m.member_path for m in report.members], ["visible.bin"])
        self.assertTrue(any("encrypted archive member" in item for item in report.suspicious_indicators))

    def test_zip_crc_failure_isolated_and_later_members_still_inspected(self):
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_STORED) as zf:
            zf.writestr("corrupt.bin", b"corrupt-me")
            zf.writestr("good.bin", b"still-readable")
        raw = bytearray(buf.getvalue())
        with zipfile.ZipFile(io.BytesIO(raw), "r") as zf:
            info = zf.getinfo("corrupt.bin")
            name_len, extra_len = struct.unpack_from("<HH", raw, info.header_offset + 26)
            data_offset = info.header_offset + 30 + name_len + extra_len
        raw[data_offset] ^= 0x01
        report = ArchiveContainerTriageEngine().triage_container(bytes(raw))
        self.assertEqual(report.bundler_metadata["member_read_errors_count"], 1)
        self.assertFalse(report.bundler_metadata["analysis_complete"])
        self.assertEqual([m.member_path for m in report.members], ["good.bin"])
        self.assertTrue(any("Failed to inspect archive member 'corrupt.bin'" in item for item in report.suspicious_indicators))

    def test_zip_member_limit_marks_report_incomplete(self):
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_STORED) as zf:
            for i in range(4):
                zf.writestr(f"member-{i}.bin", bytes([i]))
        with patch.object(ArchiveContainerTriageEngine, "MAX_INSPECTED_MEMBERS", 2):
            report = ArchiveContainerTriageEngine().triage_container(buf.getvalue())
        self.assertTrue(report.bundler_metadata["inspection_truncated"])
        self.assertFalse(report.bundler_metadata["analysis_complete"])
        self.assertEqual(report.bundler_metadata["archive_entries_inspected"], 2)

    def test_zip_compression_ratio_budget_blocks_bomb_member(self):
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
            zf.writestr("compressed.txt", b"A" * (1024 * 1024))
        report = ArchiveContainerTriageEngine().triage_container(buf.getvalue())
        self.assertTrue(report.zip_bomb_blocked)
        self.assertEqual(report.total_members_inspected, 0)
        self.assertTrue(any("zip-bomb" in item for item in report.suspicious_indicators))

    def test_total_uncompressed_budget_stops_later_members(self):
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w", zipfile.ZIP_STORED) as zf:
            zf.writestr("first.bin", b"1234")
            zf.writestr("second.bin", b"5678")
        with patch.object(
            ArchiveContainerTriageEngine, "MAX_TOTAL_UNCOMPRESSED_BYTES", 5
        ):
            report = ArchiveContainerTriageEngine().triage_container(buf.getvalue())
        self.assertTrue(report.zip_bomb_blocked)
        self.assertEqual(report.total_members_inspected, 1)
        self.assertEqual(report.bundler_metadata["total_uncompressed_bytes"], 4)

    def test_container_input_size_budget_is_reported(self):
        data = b"%PDF-" + (b"x" * 64)
        with patch.object(ArchiveContainerTriageEngine, "MAX_CONTAINER_INPUT_BYTES", 16):
            report = ArchiveContainerTriageEngine().triage_container(data)
        self.assertEqual(report.container_type, "INPUT_BUDGET_EXCEEDED")
        self.assertFalse(report.zip_bomb_blocked)
        self.assertEqual(report.total_members_inspected, 0)

    def test_pyinstaller_pdf_and_ole2_dropper_triage(self):
        eng = ArchiveContainerTriageEngine()
        # 1. PyInstaller CArchive ('MEI\x0c\x0b\x0a\x0b\x0e') with Python 3.11 (311)
        pyinst_blob = b"MZ" + b"\x00" * 128 + b"payload_loader.pyc\x00" + eng.PYINSTALLER_MAGIC + struct.pack("!iii", 1024, 64, 311) + b"\x00" * 64
        r_py = eng.triage_container(pyinst_blob)
        self.assertEqual(r_py.container_type, "PYINSTALLER_BUNDLE")
        self.assertEqual(r_py.bundler_metadata["python_version"], "Python 3.11")
        self.assertIn("payload_loader.pyc", r_py.bundler_metadata["embedded_modules"])

        # 2. PDF with /OpenAction and /JavaScript
        pdf_blob = b"%PDF-1.7\n1 0 obj << /OpenAction << /JS (app.alert(1)) /JavaScript >> >> endobj"
        r_pdf = eng.triage_container(pdf_blob)
        self.assertEqual(r_pdf.container_type, "PDF_DOCUMENT")
        self.assertGreaterEqual(len(r_pdf.suspicious_indicators), 2)

        # 3. OLE2 Compound Document with VBA macro stream
        ole_blob = eng.OLE2_MAGIC + b"\x00" * 64 + b"Attribute VB_Name = \"AutoOpenMacro\""
        r_ole = eng.triage_container(ole_blob)
        self.assertEqual(r_ole.container_type, "OLE2_COMPOUND")
        self.assertTrue(any("VBA Macro" in s for s in r_ole.suspicious_indicators))


class TestPhase77YaraSigmaAndSTIX21Generator(unittest.TestCase):
    def test_yara_sigma_and_stix21_synthesis_filters_noise_and_masks_opcodes(self):
        # Sample PE with a relative CALL (E8 11 22 33 44), noise string 'kernel32.dll', and high-specificity C2 URL + mutex
        code_slice = b"\x55\x48\x89\xe5\xe8\x11\x22\x33\x44\xc3"
        sample = (
            b"MZ" + b"\x90" * 62 + b"PE\x00\x00"
            + code_slice
            + b"\x00kernel32.dll\x00https://beacon.vanguard-c2.example/checkin\x00Global\\VanguardMutex_42\x00"
        )
        intel = BinaryIntelEngine(sample, filepath="vanguard_beacon.exe")
        bundle = YaraSigmaIOCGenerator().generate_all(sample, intel.get_full_dossier(), code_slice=code_slice)

        # Verify relative call displacement is wildcarded as E8 ?? ?? ?? ??
        self.assertIn("55 48 89 E5 E8 ?? ?? ?? ?? C3", bundle.yara_rule_source)
        # Verify C2 URL and Mutex are included in YARA & SIGMA while generic kernel32.dll noise is excluded
        self.assertIn("https://beacon.vanguard-c2.example/checkin", bundle.yara_rule_source)
        self.assertIn("Global\\\\VanguardMutex_42", bundle.yara_rule_source)
        self.assertNotIn('"kernel32.dll"', bundle.yara_rule_source)
        self.assertIn("logsource:", bundle.sigma_rule_yaml)
        self.assertEqual(bundle.stix21_bundle_json["type"], "bundle")


class TestPhase78Layer2BridgeExporter(unittest.TestCase):
    def test_export_ida_ghidra_binja_and_x64dbg_dd64_bridge(self):
        sample = b"MZ" + b"\x90" * 62 + b"PE\x00\x00" + b"\x55\x48\x89\xe5\xc3" + b"\x00strcpy\x00system\x00"
        intel = BinaryIntelEngine(sample, filepath="bridge_test.exe")
        pkg = Tier2BridgeExporter().export_bridge_package(
            intel.get_full_dossier(),
            symbol_renames={"0x401000": "triage_entry_main"},
            analyst_comments={"0x401000": "Layer-1 verified entry point"},
        )
        self.assertGreaterEqual(pkg.total_annotations_exported, 3)
        self.assertIn("idc.set_name(0x401000", pkg.idapython_triage_script)
        self.assertIn("idc.set_color", pkg.idapython_triage_script)
        self.assertIn("bm.setBookmark", pkg.ghidra_triage_script)
        self.assertIn("bv.set_comment_at", pkg.binary_ninja_triage_script)
        self.assertEqual(pkg.x64dbg_dd64_database_json["labels"][0]["text"], "triage_entry_main")


class TestPhase79To80TEBPEBEmulatorWebAndVanguardCLI(unittest.TestCase):
    def test_emulator_teb_peb_ldr_traversal_and_scaled_sib_addressing(self):
        emu = DeterministicCPUEmulator(arch="x64", base_va=0x401000)
        # Verify synthetic TEB (0x3060) -> PEB (0x4000) -> LDR (0x5000) -> InMemoryOrder (0x5100) -> DllBase (0x70000000)
        peb_ptr = struct.unpack("<Q", emu.read_mem(0x3060, 8))[0]
        self.assertEqual(peb_ptr, 0x4000)
        ldr_ptr = struct.unpack("<Q", emu.read_mem(peb_ptr + 0x18, 8))[0]
        self.assertEqual(ldr_ptr, 0x5000)
        dll_base = struct.unpack("<Q", emu.read_mem(0x5120, 8))[0]
        self.assertEqual(dll_base, 0x70000000)

        # Verify scaled-index-displacement effective address evaluation: [rdi + rax*4 + 0x20]
        emu.regs["rdi"] = 0x50000000
        emu.regs["rax"] = 3
        ea = emu._eval_ea("qword ptr [rdi + rax*4 + 0x20]")
        self.assertEqual(ea, 0x50000000 + 12 + 0x20)

    def test_vanguard_cli_doctor_and_web_yara_bridge_container_endpoints(self):
        repo_root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        doc_proc = subprocess.run(
            [sys.executable, "-m", "reverse_forge.cli", "doctor"],
            cwd=repo_root,
            capture_output=True, text=True, check=True,
        )
        doc = json.loads(doc_proc.stdout)
        self.assertIn(doc["version"], ("0.0.1", "13.0.0-vanguard", "14.0.0-transcendent", "15.0.0-rust-titan", "16.0.0-omni-rust", "17.0.0-rust-dominion", "18.0.0-rust-sovereign", "19.0.0-rust-singularity", "20.0.0-rust-omega", "21.0.0-rust-apex", "22.0.0-rust-eternal", "23.0.0-rust-zenith", "24.0.0-rust-omni-complete", "25.0.0-rust-transcendent", "26.0.0-rust-bicentennial"))
        self.assertGreaterEqual(doc["phases_implemented"], 80)
        self.assertGreaterEqual(doc["internal_engines_count"], 71)
        self.assertEqual(doc["internal_engines_status"], "ALL_READY")

        class QuietServer(socketserver.TCPServer):
            allow_reuse_address = True

        httpd = QuietServer(("127.0.0.1", 0), GUIWorkbenchHandler)
        port = httpd.server_address[1]
        t = threading.Thread(target=httpd.serve_forever, daemon=True)
        t.start()
        try:
            with tempfile.NamedTemporaryFile(suffix=".exe", delete=False) as tf:
                tf.write(b"MZ" + b"\x90" * 62 + b"PE\x00\x00" + b"\x55\x48\x89\xe5\xc3" + b"\x00https://c2.vanguard.example/gate\x00")
                tmp_path = tf.name

            base_url = f"http://127.0.0.1:{port}"

            class VerifiedTestPrincipal:
                uid = "gui-test-user"
                tenant_id = "gui-test-tenant"

                @staticmethod
                def is_cryptographically_verified():
                    return True

            with patch.object(
                GUIWorkbenchHandler,
                "_get_auth_user",
                return_value=VerifiedTestPrincipal(),
            ):
                with urllib.request.urlopen(f"{base_url}/api/yara?path={tmp_path}") as r_y:
                    y_doc = json.loads(r_y.read().decode("utf-8"))
                self.assertEqual(y_doc["status"], "ok")
                self.assertIn("rule RF_Triage_", y_doc["detection_bundle"]["yara_rule_source"])

                with urllib.request.urlopen(f"{base_url}/api/bridge?path={tmp_path}") as r_b:
                    b_doc = json.loads(r_b.read().decode("utf-8"))
                self.assertEqual(b_doc["status"], "ok")
                self.assertIn("apply_reverse_forge_layer1_triage", b_doc["bridge_package"]["idapython_triage_script"])
        finally:
            httpd.shutdown()
            httpd.server_close()
            if os.path.exists(tmp_path):
                os.remove(tmp_path)


if __name__ == "__main__":
    unittest.main()

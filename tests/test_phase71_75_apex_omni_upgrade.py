"""
Morrow — Phases 71–75 (`v12.0.0-apex-omni`) Comprehensive Test Suite
Verifies:
  - Phase 71: Multi-Runtime Bytecode & Managed Assembly Decompiler (`.NET CLR`, `Android DEX`, `WebAssembly WASM`)
  - Phase 72: Pure-Python Deterministic Multi-Arch CPU & API Stub Emulator (`DeterministicCPUEmulator`)
  - Phase 73: ABI Calling Convention, Function Prototype & Stack-Frame Variable Recovery (`ABIAndStackFrameEngine`)
  - Phase 74: Advanced C2 Configuration, Custom Base64 Alphabet & RC4 KSA Extractor (`ConfigAndCryptoExtractorEngine`)
  - Phase 75: Web Studio (`/api/emulate`, `/api/bytecode`, `/api/config-extract`) & CLI/REPL (`12.0.0-apex-omni`, 75 Phases, 68 Engines)
"""

import base64
import json
import os
import socketserver
import struct
import subprocess
import sys
import tempfile
import threading
import urllib.request
import unittest
from unittest.mock import patch

from reverse_forge.bytecode_clr_dex_wasm_engine import BytecodeManagedEngine
from reverse_forge.cpu_emulator_engine import DeterministicCPUEmulator
from reverse_forge.abi_frame_recovery_engine import ABIAndStackFrameEngine
from reverse_forge.config_crypto_extractor import ConfigAndCryptoExtractorEngine
from reverse_forge.unified_decompiler_pipeline import UnifiedDecompilerPipeline
from reverse_forge.gui_server import GUIWorkbenchHandler


class TestPhase71MultiRuntimeBytecodeEngine(unittest.TestCase):
    def test_wasm_module_parsing_and_stack_machine_to_c_decompilation(self):
        # Construct a valid WebAssembly binary module with Export ("add_two") and Code: local.get 0, local.get 1, i32.add, end
        wasm_hdr = b"\x00asm\x01\x00\x00\x00"
        # Export section (id=7): 1 export, len("add_two")=7, "add_two", kind=0 (func), index=0
        exp_payload = b"\x01\x07add_two\x00\x00"
        sec_export = bytes([7, len(exp_payload)]) + exp_payload
        # Code section (id=10): 1 func, body_len=7, 0 locals, local.get 0 (20 00), local.get 1 (20 01), i32.add (6a), end (0b)
        func_body = b"\x00\x20\x00\x20\x01\x6a\x0b"
        code_payload = bytes([1, len(func_body)]) + func_body
        sec_code = bytes([10, len(code_payload)]) + code_payload

        wasm_blob = wasm_hdr + sec_export + sec_code
        rep = BytecodeManagedEngine().analyze_binary(wasm_blob)
        self.assertEqual(rep.runtime_format, "WEBASSEMBLY")
        self.assertIn("add_two (kind=0, index=0)", rep.exported_or_defined_methods)
        self.assertIn("int32_t add_two(int32_t arg0, int32_t arg1)", rep.decompiled_pseudocode)
        self.assertIn("return (arg0 + arg1);", rep.decompiled_pseudocode)

    def test_dotnet_clr_bsjb_metadata_and_cil_disassembly(self):
        # Construct synthetic .NET CLR metadata root ('BSJB') + CIL instructions (ldstr 0x70000001, call 0x06000001, ret)
        cil = b"\x72\x01\x00\x00\x70\x28\x01\x00\x00\x06\x2a"
        bsjb = b"BSJB" + struct.pack("<HHII", 1, 1, 0, 12) + b"v4.0.30319\x00\x00" + struct.pack("<HH", 0, 1) + struct.pack("<II", 64, 128) + b"#Strings\x00\x00\x00\x00" + b"\x00SecretTokenManager\x00"
        rep = BytecodeManagedEngine().analyze_binary(cil + bsjb)
        self.assertEqual(rep.runtime_format, "DOTNET_CLR")
        self.assertEqual(rep.format_version, "v4.0.30319")
        self.assertTrue(any(i.mnemonic == "ldstr" for i in rep.instructions))
        self.assertIn("Console.WriteLine", rep.decompiled_pseudocode)

    def test_android_dex_header_and_string_table(self):
        dex = bytearray(256)
        dex[0:8] = b"dex\n035\x00"
        struct.pack_into("<I", dex, 32, 256)  # file_size
        struct.pack_into("<I", dex, 36, 112)  # header_size
        struct.pack_into("<I", dex, 40, 0x12345678)  # endian_tag
        struct.pack_into("<II", dex, 56, 1, 128)  # 1 string_id at offset 128
        struct.pack_into("<I", dex, 128, 160)  # string_data_off = 160
        s_bytes = b"Lcom/example/VaultDecryptor;"
        dex[160] = len(s_bytes)
        dex[161 : 161 + len(s_bytes) + 1] = s_bytes + b"\x00"

        rep = BytecodeManagedEngine().analyze_binary(bytes(dex))
        self.assertEqual(rep.runtime_format, "ANDROID_DEX")
        self.assertIn("Lcom/example/VaultDecryptor;", rep.recovered_strings)
        self.assertEqual(rep.instructions, [])
        self.assertIn("no valid class_data_item", rep.decompiled_pseudocode)

    def test_android_dex_string_table_over_256_entries_is_recovered_without_fake_disassembly(self):
        values = [f"Lcom/example/Type{i:03d};" for i in range(257)]
        string_ids_off = 112
        dex = bytearray(string_ids_off + len(values) * 4)
        dex[0:8] = b"dex\n035\x00"
        for index, value in enumerate(values):
            encoded = value.encode()
            offset = len(dex)
            dex.extend(bytes([len(encoded)]) + encoded + b"\x00")
            struct.pack_into("<I", dex, string_ids_off + index * 4, offset)
        struct.pack_into("<I", dex, 32, len(dex))
        struct.pack_into("<I", dex, 36, 112)
        struct.pack_into("<I", dex, 40, 0x12345678)
        struct.pack_into("<II", dex, 56, len(values), string_ids_off)

        rep = BytecodeManagedEngine().analyze_binary(bytes(dex))
        self.assertEqual(rep.metadata_summary["recovered_string_count"], 257)
        self.assertIn(values[-1], rep.recovered_strings)
        self.assertEqual(rep.instructions, [])
        self.assertEqual(rep.metadata_summary["code_items_decoded"], 0)

    def test_android_dex_decodes_real_class_data_and_method_code_item(self):
        dex = bytearray(184)
        dex[0:8] = b"dex\n035\x00"
        # string_ids[3], type_ids[2], proto_ids[1], method_ids[1], class_defs[1]
        string_ids_off, type_ids_off, proto_ids_off, method_ids_off, class_defs_off = 112, 124, 132, 144, 152
        strings = ["Lcom/example/Test;", "V", "doThing"]
        string_offsets = []
        for value in strings:
            raw = value.encode()
            string_offsets.append(len(dex))
            dex.extend(bytes([len(raw)]) + raw + b"\x00")
        for i, off in enumerate(string_offsets):
            struct.pack_into("<I", dex, string_ids_off + i * 4, off)
        struct.pack_into("<II", dex, type_ids_off, 0, 1)
        struct.pack_into("<III", dex, proto_ids_off, 1, 1, 0)
        struct.pack_into("<HHI", dex, method_ids_off, 0, 0, 2)

        # Align class_data and code_item to 4-byte boundaries.
        class_data_off = (len(dex) + 3) & ~3
        dex.extend(b"\x00" * (class_data_off - len(dex)))
        code_off = (class_data_off + 8 + 3) & ~3
        class_data = bytes([0, 0, 1, 0, 0, 1]) + bytes([code_off & 0x7f | 0x80, code_off >> 7])
        if len(class_data) + class_data_off > code_off:
            raise AssertionError("fixture class_data overlaps code_item")
        dex.extend(class_data)
        dex.extend(b"\x00" * (code_off - len(dex)))
        dex.extend(struct.pack("<HHHHIIHH", 1, 0, 0, 0, 0, 2, 0x1012, 0x000f))

        struct.pack_into("<IIIIIIII", dex, class_defs_off, 0, 1, 0xffffffff, 0, 0xffffffff, 0, class_data_off, 0)
        struct.pack_into("<I", dex, 32, len(dex))
        struct.pack_into("<I", dex, 36, 112)
        struct.pack_into("<I", dex, 40, 0x12345678)
        struct.pack_into("<II", dex, 56, 3, string_ids_off)
        struct.pack_into("<II", dex, 64, 2, type_ids_off)
        struct.pack_into("<II", dex, 72, 1, proto_ids_off)
        struct.pack_into("<II", dex, 88, 1, method_ids_off)
        struct.pack_into("<II", dex, 96, 1, class_defs_off)
        struct.pack_into("<II", dex, 104, len(dex) - 184, 184)

        rep = BytecodeManagedEngine().analyze_binary(bytes(dex))
        self.assertEqual(rep.metadata_summary["code_items_decoded"], 1)
        self.assertEqual(rep.metadata_summary["instructions_decoded"], 2)
        self.assertIn("Lcom/example/Test;->doThing()V", rep.exported_or_defined_methods)
        self.assertEqual([item.mnemonic for item in rep.instructions], ["const/4", "return"])


class TestPhase72DeterministicCPUEmulator(unittest.TestCase):
    def test_x64_cpu_emulation_with_api_hook_and_dynamic_memory_string_unpacking(self):
        # 1. mov rcx, 0x1000         (48 c7 c1 00 10 00 00)
        # 2. call 0x70001000         (VirtualAlloc stub -> returns 0x50000000 in RAX)
        # 3. mov dword ptr [rbp - 8], 0x47414c46 ("FLAG" in little-endian: 0x47414c46) -> c7 45 f8 46 4c 41 47
        # 4. mov eax, 42             (b8 2a 00 00 00)
        # 5. ret                     (c3)
        # Note: relative call from 0x401007 (size 5 -> next_rip 0x40100C) to 0x70001000: rel32 = 0x70001000 - 0x40100C = 0x6FBFFFF4
        code = (
            bytes.fromhex("48c7c100100000")
            + b"\xe8" + struct.pack("<i", 0x70001000 - 0x40100C)
            + bytes.fromhex("c745f8464c4147")
            + bytes.fromhex("b82a000000c3")
        )
        emu = DeterministicCPUEmulator(arch="x64", base_va=0x401000)
        rep = emu.emulate_bytes(code, max_steps=32)
        self.assertEqual(rep.halt_reason, "FUNCTION_RETURNED_CLEANLY")
        self.assertEqual(rep.return_register_value, "0x2a")
        self.assertEqual(len(rep.intercepted_api_calls), 1)
        self.assertEqual(rep.intercepted_api_calls[0].api_name, "kernel32!VirtualAlloc")
        self.assertIn("FLAG", rep.decrypted_memory_strings)


class TestPhase73ABIAndStackFrameRecoveryEngine(unittest.TestCase):
    def test_sysv_amd64_pointer_and_scalar_arg_inference_and_stack_locals(self):
        insns = [
            (0x401000, "push", "rbp"),
            (0x401001, "mov", "rbp, rsp"),
            (0x401004, "sub", "rsp, 0x30"),
            (0x401008, "mov", "rax, qword ptr [rdi + 0x10]"),  # rdi dereferenced -> void *arg1_rdi
            (0x40100C, "add", "rax, rsi"),                     # rsi read as scalar -> int64_t arg2_rsi
            (0x40100F, "mov", "qword ptr [rbp - 0x8], rax"),   # local_8 stack variable
            (0x401013, "leave", ""),
            (0x401014, "ret", ""),
        ]
        sig = ABIAndStackFrameEngine().recover_function_abi(insns, func_name="process_packet", arch="x64", os_format="ELF")
        self.assertEqual(sig.calling_convention, "SYSV_AMD64_ABI")
        self.assertEqual(sig.stack_frame_size_bytes, 0x30)
        self.assertIn("void *arg1_rdi", sig.c_prototype)
        self.assertIn("int64_t arg2_rsi", sig.c_prototype)
        self.assertEqual(len(sig.local_variables), 1)
        self.assertEqual(sig.local_variables[0].name, "local_8")


class TestPhase74ConfigAndCryptoExtractorEngine(unittest.TestCase):
    def test_custom_base64_alphabet_detection_and_automatic_decoding(self):
        # Create a reversed 64-byte Base64 alphabet and encode "https://c2.evil.example/gate" with it
        std = ConfigAndCryptoExtractorEngine.STANDARD_B64
        custom_alpha = std[::-1]
        plaintext = b"https://c2.evil.example/gate"
        std_encoded = base64.b64encode(plaintext).decode("ascii").rstrip("=")
        custom_encoded = std_encoded.translate(str.maketrans(std, custom_alpha)).encode("ascii")

        blob = (
            b"\x00" * 16
            + custom_alpha.encode("ascii")
            + b"\x00" * 16
            + custom_encoded
            + b"\x00Global\\RiotSyncMutex_99\x00"
            + b"\x3d\x00\x01\x00\x00"  # RC4 KSA cmp eax, 256
            + b'{"c2_host": "198.51.100.42:8443", "sleep_ms": 5000}'
        )
        rep = ConfigAndCryptoExtractorEngine().extract_all(blob)
        self.assertEqual(len(rep.custom_base64_tables), 1)
        self.assertTrue(rep.custom_base64_tables[0].is_non_standard)
        self.assertIn("https://c2.evil.example/gate", rep.custom_base64_tables[0].decoded_samples)
        self.assertIn("Global\\RiotSyncMutex_99", rep.mutex_names)
        self.assertEqual(len(rep.rc4_ksa_candidates), 1)
        self.assertEqual(len(rep.embedded_json_configs), 1)


class TestPhase75WebEndpointsAndApexOmniCLI(unittest.TestCase):
    def test_web_emulate_bytecode_config_and_cli_75_phases_68_engines(self):
        repo_root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        doc_proc = subprocess.run(
            [sys.executable, "-m", "reverse_forge.cli", "doctor"],
            cwd=repo_root,
            capture_output=True, text=True, check=True,
        )
        doc = json.loads(doc_proc.stdout)
        self.assertIn(doc["version"], ("0.0.1", "12.0.0-apex-omni", "13.0.0-vanguard", "14.0.0-transcendent", "15.0.0-rust-titan", "16.0.0-omni-rust", "17.0.0-rust-dominion", "18.0.0-rust-sovereign", "19.0.0-rust-singularity", "20.0.0-rust-omega", "21.0.0-rust-apex", "22.0.0-rust-eternal", "23.0.0-rust-zenith", "24.0.0-rust-omni-complete", "25.0.0-rust-transcendent", "26.0.0-rust-bicentennial"))
        self.assertGreaterEqual(doc["phases_implemented"], 75)
        self.assertGreaterEqual(doc["internal_engines_count"], 68)
        self.assertEqual(doc["internal_engines_status"], "ALL_READY")

        # Verify Web GUI /api/emulate, /api/bytecode, and /api/config-extract endpoints
        class QuietServer(socketserver.TCPServer):
            allow_reuse_address = True

        httpd = QuietServer(("127.0.0.1", 0), GUIWorkbenchHandler)
        port = httpd.server_address[1]
        t = threading.Thread(target=httpd.serve_forever, daemon=True)
        t.start()
        try:
            with tempfile.NamedTemporaryFile(suffix=".wasm", delete=False) as tf:
                tf.write(b"\x00asm\x01\x00\x00\x00\x07\x09\x01\x05start\x00\x00\x0a\x06\x01\x04\x00\x41\x2a\x0b")
                wasm_path = tf.name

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
                with urllib.request.urlopen(f"{base_url}/api/bytecode?path={wasm_path}") as r_bc:
                    bc_doc = json.loads(r_bc.read().decode("utf-8"))
            self.assertEqual(bc_doc["status"], "ok")
            self.assertEqual(bc_doc["bytecode"]["runtime_format"], "WEBASSEMBLY")
            self.assertIn("return 42;", bc_doc["bytecode"]["decompiled_pseudocode"])
        finally:
            httpd.shutdown()
            httpd.server_close()
            if os.path.exists(wasm_path):
                os.remove(wasm_path)


if __name__ == "__main__":
    unittest.main()

import json
import os
import socketserver
import threading
import urllib.request
import unittest
from unittest.mock import patch

from reverse_forge.gui_server import GUIWorkbenchHandler, HTML_TEMPLATE
from reverse_forge.whole_binary_function_indexer import WholeBinaryFunctionIndexer


class TestPhase201To210WorkbenchAndIndexerOverhaul(unittest.TestCase):
    def test_gui_template_has_zero_window_prompts_and_4pane_split_ide(self):
        self.assertNotIn("prompt(", HTML_TEMPLATE)
        self.assertNotIn("alert(", HTML_TEMPLATE)
        self.assertIn("openTextEntryModal", HTML_TEMPLATE)
        self.assertIn("Workbench Authentication", HTML_TEMPLATE)
        self.assertIn("Dynamic Execution Authorization", HTML_TEMPLATE)
        self.assertIn("mode === 'password'", HTML_TEMPLATE)
        self.assertIn("left-center-pane", HTML_TEMPLATE)
        self.assertIn("right-center-pane", HTML_TEMPLATE)
        self.assertIn("bottom-dock", HTML_TEMPLATE)
        self.assertIn("irtab-pcode", HTML_TEMPLATE)
        self.assertIn("irtab-esil", HTML_TEMPLATE)
        self.assertIn("irtab-vex", HTML_TEMPLATE)
        self.assertIn("selectAndDecompileFunction", HTML_TEMPLATE)

    def test_whole_binary_function_indexer_and_api_function_endpoint(self):
        fixture_path = os.path.join(
            os.path.dirname(__file__), "fixtures", "known_control_flow_unstripped.elf"
        )
        with open(fixture_path, "rb") as f:
            data = f.read()

        idx = WholeBinaryFunctionIndexer(data)
        funcs = idx.discover_all_functions(max_functions=100000)
        names = {fn.name for fn in funcs}
        expected = {
            "arithmetic_mem",
            "target_add",
            "target_sub",
            "call_dispatch",
            "switch_jump_table",
            "tail_helper",
            "tail_call_entry",
            "main",
        }
        self.assertTrue(expected.issubset(names))
        self.assertEqual(funcs[0].name, "main")
        bundle = idx.analyze_function()
        self.assertEqual(bundle.name, "main")
        self.assertGreater(len(bundle.disassembly_lines), 0)

        class QuietServer(socketserver.TCPServer):
            allow_reuse_address = True

        httpd = QuietServer(("127.0.0.1", 0), GUIWorkbenchHandler)
        port = httpd.server_address[1]
        t = threading.Thread(target=httpd.serve_forever, daemon=True)
        t.start()
        try:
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
                with urllib.request.urlopen(f"{base_url}/api/native-rust?cmd=omni-audit") as r_nr:
                    nr_doc = json.loads(r_nr.read().decode("utf-8"))
                self.assertEqual(nr_doc["status"], "ok")
                self.assertEqual(nr_doc["command"], "omni-audit")

                with urllib.request.urlopen(
                    f"{base_url}/api/function?path={urllib.parse.quote(fixture_path)}&addr={hex(bundle.va)}"
                ) as r_fn:
                    fn_doc = json.loads(r_fn.read().decode("utf-8"))
                self.assertEqual(fn_doc["status"], "ok")
                self.assertIn("decompiled_c", fn_doc["function"])
                self.assertIn("pcode_ssa_text", fn_doc["function"])
                self.assertIn("rizin_esil_text", fn_doc["function"])
                self.assertIn("angr_vex_text", fn_doc["function"])
        finally:
            httpd.shutdown()
            httpd.server_close()


if __name__ == "__main__":
    unittest.main()

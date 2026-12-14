"""Regression tests for the Morrow GUI API's default-deny read boundary."""

from __future__ import annotations

import ast
import inspect
import json
import os
import socketserver
import threading
import textwrap
import tempfile
import time
import urllib.parse
import urllib.error
import urllib.request
import unittest
from unittest.mock import patch

from reverse_forge.gui_server import BackgroundJobManager, GUIWorkbenchHandler


class _VerifiedPrincipal:
    uid = "read-api-test-user"
    tenant_id = "read-api-test-tenant"

    @staticmethod
    def is_cryptographically_verified() -> bool:
        return True

    @staticmethod
    def can_modify() -> bool:
        return True


class _OtherVerifiedPrincipal:
    uid = "read-api-other-user"
    tenant_id = "read-api-test-tenant"

    @staticmethod
    def is_cryptographically_verified() -> bool:
        return True

    @staticmethod
    def can_modify() -> bool:
        return True


class _OtherTenantPrincipal:
    uid = "read-api-test-user"
    tenant_id = "read-api-other-tenant"

    @staticmethod
    def is_cryptographically_verified() -> bool:
        return True

    @staticmethod
    def can_modify() -> bool:
        return True


class _TestServer(socketserver.TCPServer):
    allow_reuse_address = True


class TestGuiReadApiAuthentication(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.server = None
        for port in range(18150, 18220):
            try:
                cls.server = _TestServer(("127.0.0.1", port), GUIWorkbenchHandler)
                break
            except OSError:
                continue
        if cls.server is None:
            raise RuntimeError("Unable to bind GUI API test server")
        cls.port = cls.server.server_address[1]
        cls.thread = threading.Thread(target=cls.server.serve_forever, daemon=True)
        cls.thread.start()
        time.sleep(0.05)
        cls.base_url = f"http://127.0.0.1:{cls.port}"

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()
        cls.thread.join(timeout=2)

    def _get(self, path: str, headers: dict | None = None):
        request = urllib.request.Request(self.base_url + path, headers=headers or {})
        try:
            with urllib.request.urlopen(request, timeout=3) as response:
                return response.status, json.loads(response.read().decode("utf-8"))
        except urllib.error.HTTPError as error:
            body = error.read().decode("utf-8")
            try:
                payload = json.loads(body)
            except ValueError:
                payload = {"body": body}
            return error.code, payload

    def _post(self, path: str, body: bytes = b"{}", headers: dict | None = None):
        request_headers = {"Content-Type": "application/json", **(headers or {})}
        request = urllib.request.Request(
            self.base_url + path, data=body, headers=request_headers, method="POST"
        )
        try:
            with urllib.request.urlopen(request, timeout=3) as response:
                return response.status, json.loads(response.read().decode("utf-8"))
        except urllib.error.HTTPError as error:
            response_body = error.read().decode("utf-8")
            try:
                payload = json.loads(response_body)
            except ValueError:
                payload = {"body": response_body}
            return error.code, payload

    def test_target_and_project_read_routes_require_verified_identity(self):
        # Keep this list synchronized with docs/GUI_API_ROUTE_AUDIT.md.
        # Every functional GET route must pass the shared default-deny identity gate.
        protected_paths = (
            "/api/cloud/status",
            "/api/jobs",
            "/api/investigate/status",
            "/api/function",
            "/api/native-rust",
            "/api/pcap",
            "/api/imhex",
            "/api/rust-bench",
            "/api/decompile-fuse",
            "/api/memory-dump",
            "/api/yara",
            "/api/bridge",
            "/api/container",
            "/api/emulate",
            "/api/bytecode",
            "/api/config-extract",
            "/api/vulns",
            "/api/project/export",
            "/api/project/state",
            "/api/export-header",
            "/api/load",
            "/api/analyze",
            "/api/hex",
            "/api/cfg",
            "/api/inspect",
            "/api/query",
            "/api/canvas",
            "/api/decompile",
        )
        # Derive the GET route inventory from the actual handler AST so a new route
        # cannot silently escape the authentication regression matrix.
        handler_tree = ast.parse(textwrap.dedent(inspect.getsource(GUIWorkbenchHandler.do_GET)))
        source_routes = {
            node.comparators[0].value
            for node in ast.walk(handler_tree)
            if isinstance(node, ast.Compare)
            and isinstance(node.left, ast.Name)
            and node.left.id == "path"
            and len(node.ops) == 1
            and isinstance(node.ops[0], ast.Eq)
            and len(node.comparators) == 1
            and isinstance(node.comparators[0], ast.Constant)
            and isinstance(node.comparators[0].value, str)
            and node.comparators[0].value.startswith("/api/")
        }
        expected_protected = source_routes - {
            "/api/status",
            "/api/capabilities",
            "/api/cloud/sync",
            "/api/pipeline",
            "/api/debug",
            "/api/force-exec",
        }
        self.assertEqual(set(protected_paths), expected_protected)

        for path in protected_paths:
            with self.subTest(path=path):
                status, payload = self._get(path)
                self.assertEqual(status, 401)
                self.assertEqual(payload.get("status"), "error")

    def test_every_post_route_requires_verified_identity(self):
        # POST endpoints are state-changing or expose privileged analysis operations.
        protected_paths = (
            "/api/investigate/compile",
            "/api/investigate/start",
            "/api/investigate/approve",
            "/api/pipeline",
            "/api/cloud/sync",
            "/api/force-exec",
            "/api/debug",
            "/api/upload",
            "/api/annotate",
            "/api/project/import",
            "/api/patch",
        )
        handler_tree = ast.parse(textwrap.dedent(inspect.getsource(GUIWorkbenchHandler.do_POST)))
        source_routes = {
            node.comparators[0].value
            for node in ast.walk(handler_tree)
            if isinstance(node, ast.Compare)
            and isinstance(node.left, ast.Name)
            and node.left.id == "path"
            and len(node.ops) == 1
            and isinstance(node.ops[0], ast.Eq)
            and len(node.comparators) == 1
            and isinstance(node.comparators[0], ast.Constant)
            and isinstance(node.comparators[0].value, str)
            and node.comparators[0].value.startswith("/api/")
        }
        self.assertEqual(set(protected_paths), source_routes)

        for path in protected_paths:
            with self.subTest(path=path):
                status, payload = self._post(path)
                self.assertEqual(status, 401)
                self.assertEqual(payload.get("status"), "error")

    def test_uploads_with_same_filename_do_not_overwrite_each_other(self):
        with patch.object(GUIWorkbenchHandler, "_get_auth_user", return_value=_VerifiedPrincipal()):
            first_status, first = self._post("/api/upload?filename=sample.bin", b"first-upload")
            second_status, second = self._post("/api/upload?filename=sample.bin", b"second-upload")

        self.assertEqual(first_status, 200)
        self.assertEqual(second_status, 200)
        first_path = first["saved_path"]
        second_path = second["saved_path"]
        self.assertNotEqual(first_path, second_path)
        try:
            with open(first_path, "rb") as handle:
                self.assertEqual(handle.read(), b"first-upload")
            with open(second_path, "rb") as handle:
                self.assertEqual(handle.read(), b"second-upload")
        finally:
            for saved_path in (first_path, second_path):
                try:
                    os.unlink(saved_path)
                    os.rmdir(os.path.dirname(saved_path))
                except FileNotFoundError:
                    pass

    def test_project_state_isolated_by_tenant_user_and_target(self):
        GUIWorkbenchHandler.project_dbs.clear()
        with tempfile.NamedTemporaryFile(suffix=".bin") as target:
            first_handler = object.__new__(GUIWorkbenchHandler)
            with patch.object(GUIWorkbenchHandler, "_get_auth_user", return_value=_VerifiedPrincipal()):
                first_handler._bind_project_to_path(target.name)
                first_project = first_handler.project_db

                same_principal_handler = object.__new__(GUIWorkbenchHandler)
                same_principal_handler._bind_project_to_path(target.name)
                self.assertIs(same_principal_handler.project_db, first_project)

            other_user_handler = object.__new__(GUIWorkbenchHandler)
            with patch.object(GUIWorkbenchHandler, "_get_auth_user", return_value=_OtherVerifiedPrincipal()):
                other_user_handler._bind_project_to_path(target.name)
            self.assertIsNot(other_user_handler.project_db, first_project)

            other_tenant_handler = object.__new__(GUIWorkbenchHandler)
            with patch.object(GUIWorkbenchHandler, "_get_auth_user", return_value=_OtherTenantPrincipal()):
                other_tenant_handler._bind_project_to_path(target.name)
            self.assertIsNot(other_tenant_handler.project_db, first_project)

            self.assertEqual(len(GUIWorkbenchHandler.project_dbs), 3)
            self.assertFalse(hasattr(GUIWorkbenchHandler, "project_db"))

            # A different target under the same principal is a different project.
            with tempfile.NamedTemporaryFile(suffix=".bin") as second_target:
                second_target.write(b"another target")
                second_target.flush()
                second_target_handler = object.__new__(GUIWorkbenchHandler)
                with patch.object(GUIWorkbenchHandler, "_get_auth_user", return_value=_VerifiedPrincipal()):
                    second_target_handler._bind_project_to_path(second_target.name)
                self.assertIsNot(second_target_handler.project_db, first_project)
                self.assertEqual(len(GUIWorkbenchHandler.project_dbs), 4)

            unauthenticated_handler = object.__new__(GUIWorkbenchHandler)
            with patch.object(GUIWorkbenchHandler, "_get_auth_user", return_value=None):
                with self.assertRaises(PermissionError):
                    unauthenticated_handler._bind_project_to_path(target.name)

    def test_background_jobs_enforce_principal_and_global_limits(self):
        manager = BackgroundJobManager(
            max_workers=1,
            max_pending=2,
            max_per_principal=1,
            max_retained_jobs=4,
            max_result_bytes=32,
        )
        release = threading.Event()
        try:
            first_id = manager.submit_job(
                "blocked", lambda: (release.wait(2), "first")[1],
                owner_uid="user-a", tenant_id="tenant-a",
            )
            with self.assertRaises(RuntimeError):
                manager.submit_job(
                    "same-principal", lambda: "never",
                    owner_uid="user-a", tenant_id="tenant-a",
                )

            second_id = manager.submit_job(
                "other-principal", lambda: "x" * 256,
                owner_uid="user-b", tenant_id="tenant-a",
            )
            with self.assertRaises(RuntimeError):
                manager.submit_job(
                    "queue-overflow", lambda: "never",
                    owner_uid="user-c", tenant_id="tenant-b",
                )
        finally:
            release.set()
            manager.executor.shutdown(wait=True)

        first = manager.get_job(first_id, owner_uid="user-a", tenant_id="tenant-a")
        second = manager.get_job(second_id, owner_uid="user-b", tenant_id="tenant-a")
        self.assertEqual(first["status"], "COMPLETED")
        self.assertEqual(second["status"], "COMPLETED")
        self.assertTrue(second["result_truncated"])
        self.assertTrue(second["result"]["truncated"])
        self.assertIsNone(manager.get_job(first_id, owner_uid="user-b", tenant_id="tenant-a"))
        self.assertIsNone(manager.get_job(first_id))

    def test_background_job_errors_do_not_expose_exception_messages(self):
        manager = BackgroundJobManager(max_workers=1, max_pending=2, max_per_principal=1)
        try:
            job_id = manager.submit_job(
                "failing", lambda: (_ for _ in ()).throw(RuntimeError("secret-path-and-token")),
                owner_uid="user-a", tenant_id="tenant-a",
            )
        finally:
            manager.executor.shutdown(wait=True)

        job = manager.get_job(job_id, owner_uid="user-a", tenant_id="tenant-a")
        self.assertEqual(job["status"], "FAILED")
        self.assertNotIn("secret-path-and-token", job["error"])
        self.assertEqual(job["error_type"], "RuntimeError")
        with self.assertRaises(PermissionError):
            manager.submit_job("anonymous", lambda: None)

    def test_analysis_get_routes_enforce_parameter_and_work_budgets(self):
        with tempfile.NamedTemporaryFile(suffix=".bin") as target:
            target.write(b"MZ" + (b"\\x00" * 256))
            target.flush()
            encoded_path = urllib.parse.quote(target.name)
            requests = (
                (f"/api/hex?path={encoded_path}&rows=0", 400),
                (f"/api/hex?path={encoded_path}&offset=-1", 400),
                (f"/api/imhex?path={encoded_path}&pattern=" + urllib.parse.quote("x" * 8193), 413),
                (f"/api/query?path={encoded_path}&q=" + urllib.parse.quote("x" * 257), 413),
                ("/api/canvas?zoom=nan", 400),
                ("/api/canvas?zoom=inf", 400),
                ("/api/canvas?zoom=5.0", 400),
                ("/api/jobs?id=not-a-job-id", 400),
            )
            with patch.object(GUIWorkbenchHandler, "_get_auth_user", return_value=_VerifiedPrincipal()):
                for path, expected_status in requests:
                    with self.subTest(path=path[:100]):
                        status, payload = self._get(path)
                        self.assertEqual(status, expected_status)
                        self.assertEqual(payload.get("status"), "error")

    def test_get_query_string_has_a_hard_size_limit(self):
        status, payload = self._get("/api/canvas?x=" + ("a" * 33000))
        self.assertEqual(status, 414)
        self.assertEqual(payload.get("status"), "error")

    def test_origin_guard_requires_exact_localhost_authority_and_port(self):
        from types import SimpleNamespace

        same_origin = SimpleNamespace(headers={"Origin": "http://localhost:18150", "Host": "localhost:18150"})
        other_port = SimpleNamespace(headers={"Origin": "http://localhost:3000", "Host": "localhost:18150"})
        lookalike = SimpleNamespace(headers={"Origin": "http://localhost.attacker.test", "Host": "localhost:18150"})
        no_origin = SimpleNamespace(headers={"Host": "localhost:18150"})
        self.assertTrue(GUIWorkbenchHandler._is_trusted_origin(same_origin))
        self.assertFalse(GUIWorkbenchHandler._is_trusted_origin(other_port))
        self.assertFalse(GUIWorkbenchHandler._is_trusted_origin(lookalike))
        self.assertTrue(GUIWorkbenchHandler._is_trusted_origin(no_origin))

    def test_patch_parameters_bind_all_mutation_inputs(self):
        from reverse_forge.gui_server import _prepare_patch_request

        offset, operation, first, length, _ = _prepare_patch_request(
            {"offset": "0x20", "operation": "nop", "length": 4}
        )
        self.assertEqual((offset, operation, length), (32, "nop", 4))
        _, _, second, _, _ = _prepare_patch_request(
            {"offset": "0x20", "operation": "nop", "length": 8}
        )
        self.assertNotEqual(first, second)

        _, _, raw_a, _, bytes_a = _prepare_patch_request(
            {"offset": 32, "operation": "raw", "hex_bytes": "90 90"}
        )
        _, _, raw_b, _, bytes_b = _prepare_patch_request(
            {"offset": 32, "operation": "raw", "hex_bytes": "cc cc"}
        )
        self.assertNotEqual(raw_a, raw_b)
        self.assertNotEqual(bytes_a, bytes_b)

        from reverse_forge.gui_server import _bind_patch_result
        bound_a = _bind_patch_result({"offset": 32, "operation": "invert"}, b"\\x74")
        bound_b = _bind_patch_result({"offset": 32, "operation": "invert"}, b"\\x75")
        self.assertNotEqual(bound_a, bound_b)

    def test_patch_request_rejects_unbounded_or_unknown_mutations(self):
        from reverse_forge.gui_server import _prepare_patch_request

        for payload in (
            {"offset": 0, "operation": "nop", "length": 0},
            {"offset": 0, "operation": "nop", "length": 65537},
            {"offset": 0, "operation": "unknown"},
            {"offset": -1, "operation": "nop"},
            {"offset": 0, "operation": "raw", "hex_bytes": "zz"},
        ):
            with self.subTest(payload=payload), self.assertRaises(ValueError):
                _prepare_patch_request(payload)

    def test_patch_artifact_uses_unpredictable_private_file(self):
        import stat
        from reverse_forge.gui_server import _write_patch_artifact

        path = _write_patch_artifact(b"patched")
        try:
            self.assertTrue(os.path.isfile(path))
            self.assertEqual(os.stat(path).st_mode & 0o777, 0o600)
            self.assertEqual(os.stat(os.path.dirname(path)).st_mode & 0o777, 0o700)
            with open(path, "rb") as handle:
                self.assertEqual(handle.read(), b"patched")
        finally:
            os.unlink(path)

    def test_debugger_sessions_are_isolated_by_tenant_and_user(self):
        from reverse_forge.gui_server import GUIWorkbenchHandler

        GUIWorkbenchHandler.debugger_sessions.clear()
        first, first_lock = GUIWorkbenchHandler._get_debugger_session(_VerifiedPrincipal())
        other_user, _ = GUIWorkbenchHandler._get_debugger_session(_OtherVerifiedPrincipal())
        other_tenant, _ = GUIWorkbenchHandler._get_debugger_session(_OtherTenantPrincipal())
        self.assertIsNot(first, other_user)
        self.assertIsNot(first, other_tenant)
        self.assertIsNot(other_user, other_tenant)
        with first_lock:
            first.step_into()
        self.assertEqual(int(other_user.snapshot().rip, 16), 0x401000)
        self.assertEqual(int(other_tenant.snapshot().rip, 16), 0x401000)
        reset, _ = GUIWorkbenchHandler._get_debugger_session(_VerifiedPrincipal(), reset=True)
        self.assertIsNot(first, reset)
        GUIWorkbenchHandler.debugger_sessions.clear()

    def test_legacy_mutation_get_routes_are_method_rejected(self):
        # These paths must never trigger state changes through GET, even with no token.
        for path in (
            "/api/pipeline",
            "/api/cloud/sync",
            "/api/force-exec",
            "/api/debug",
        ):
            with self.subTest(path=path):
                status, payload = self._get(path)
                self.assertEqual(status, 405)
                self.assertEqual(payload.get("status"), "error")

    def test_public_metadata_routes_remain_available(self):
        for path in ("/api/status", "/api/capabilities"):
            with self.subTest(path=path):
                status, payload = self._get(path)
                self.assertEqual(status, 200)
                self.assertEqual(payload.get("status"), "ok" if path.endswith("capabilities") else "ready")

    def test_cross_origin_request_is_rejected_before_authentication(self):
        status, payload = self._get(
            "/api/analyze",
            headers={"Origin": "https://attacker.example"},
        )
        self.assertEqual(status, 403)
        self.assertIn("cross-origin", payload.get("error", "").lower())

    def test_verified_principal_can_read_safe_target_metadata(self):
        with patch.object(GUIWorkbenchHandler, "_get_auth_user", return_value=_VerifiedPrincipal()):
            status, payload = self._get("/api/status")
            self.assertEqual(status, 200)
            self.assertEqual(payload.get("status"), "ready")

    def test_verified_principal_can_read_target_file_metadata(self):
        with tempfile.NamedTemporaryFile(suffix=".bin") as target:
            target.write(b"MZ" + (b"\x00" * 128))
            target.flush()
            path = "/api/load?path=" + urllib.parse.quote(target.name)
            with patch.object(GUIWorkbenchHandler, "_get_auth_user", return_value=_VerifiedPrincipal()):
                status, payload = self._get(path)
            self.assertEqual(status, 200)
            self.assertEqual(payload.get("status"), "ok")
            self.assertEqual(payload.get("size_bytes"), 130)


if __name__ == "__main__":
    unittest.main()

"""
Unit & Integration Test Suite for Intent-Driven Reverse Engineering Platform
(`test_intent_investigation_platform.py`)
"""

import ctypes
import json
import os
import tempfile
import time
import unittest
from unittest.mock import patch
from typing import Any, Dict

from reverse_forge.capability_registry import (
    CapabilityRegistry,
    IntegrationStrategy,
    LicenseType,
    ToolCategory,
    capability_registry,
)
from reverse_forge.intent_engine import (
    IntentCompiler,
    InvestigationObjectiveType,
    InvestigationSpecification,
    intent_compiler,
)
from reverse_forge.investigation_workflow import (
    HypothesisStatus,
    InvestigationState,
    InvestigationWorkflowEngine,
    investigation_engine,
)


class TestCapabilityRegistry(unittest.TestCase):
    """Test suite for Open-Source Capability Registry and Provenance Tracker."""

    def setUp(self) -> None:
        self.registry = CapabilityRegistry()

    def test_registry_seeding(self) -> None:
        tools = self.registry.get_all_capabilities()
        self.assertGreaterEqual(len(tools), 10)
        tool_ids = [t.tool_id for t in tools]
        self.assertIn("rust_zero_copy_parser", tool_ids)
        self.assertIn("ghidra_pcode_ssa", tool_ids)
        self.assertIn("underconstrained_visor", tool_ids)
        self.assertIn("datalog_vsa_taint", tool_ids)
        self.assertIn("yara_sigma_synthesizer", tool_ids)

    def test_filter_by_category(self) -> None:
        decomp_tools = self.registry.get_by_category(ToolCategory.DECOMPILATION)
        self.assertGreaterEqual(len(decomp_tools), 1)
        self.assertEqual(decomp_tools[0].category, ToolCategory.DECOMPILATION)

        sandbox_tools = self.registry.get_by_category(ToolCategory.EMULATION_SANDBOX)
        self.assertTrue(any(t.tool_id == "underconstrained_visor" for t in sandbox_tools))

    def test_target_matching(self) -> None:
        # Match ELF x86_64
        elf_tools = self.registry.find_matching_tools("ELF", "x86_64")
        self.assertGreater(len(elf_tools), 5)

        # Match PE x86
        pe_tools = self.registry.find_matching_tools("PE", "x86")
        self.assertGreater(len(pe_tools), 5)

    def test_export_catalog_provenance(self) -> None:
        catalog = self.registry.export_catalog()
        self.assertIsInstance(catalog, dict)
        tools = catalog.get("tools", [])
        self.assertIsInstance(tools, list)
        self.assertGreater(len(tools), 5)
        for item in tools:
            self.assertIn("tool_id", item)
            self.assertIn("name", item)
            self.assertIn("repository_url", item)
            self.assertIn("pinned_commit", item)
            self.assertIn("license", item)
            self.assertIn("strategy", item)
            self.assertIn("security_review_status", item)


class TestIntentCompiler(unittest.TestCase):
    """Test suite for Natural Language Intent Understanding and Objective Compilation."""

    def setUp(self) -> None:
        self.compiler = IntentCompiler()
        self.target = "/bin/ls" if os.path.exists("/bin/ls") else __file__

    def test_intent_classification_vulnerability(self) -> None:
        spec = self.compiler.compile(
            "Investigate possible heap buffer overflow vulnerability in user input parsing",
            self.target,
        )
        self.assertEqual(spec.objective_type, InvestigationObjectiveType.VULNERABILITY_RESEARCH)
        self.assertIn("rust_zero_copy_parser", spec.candidate_tools)
        self.assertIn("datalog_vsa_taint", spec.candidate_tools)
        self.assertFalse(spec.requires_dynamic_execution)

    def test_intent_classification_config_extraction(self) -> None:
        spec = self.compiler.compile(
            "Extract embedded configuration, c2 server domain and encryption keys",
            self.target,
        )
        self.assertEqual(spec.objective_type, InvestigationObjectiveType.CONFIG_EXTRACTION)
        self.assertFalse(spec.requires_dynamic_execution)

    def test_intent_classification_crash_root_cause(self) -> None:
        spec = self.compiler.compile(
            "Determine the root cause of sigsegv crash and faulting memory dereference",
            self.target,
        )
        self.assertEqual(spec.objective_type, InvestigationObjectiveType.CRASH_ROOT_CAUSE)
        self.assertFalse(spec.requires_dynamic_execution)
        self.assertFalse(spec.requires_hil_approval)

    def test_intent_classification_suspicious_behavior(self) -> None:
        spec = self.compiler.compile(
            "Analyze suspicious malware behavior, anti-debug evasion, and persistence",
            self.target,
        )
        self.assertEqual(spec.objective_type, InvestigationObjectiveType.SUSPICIOUS_BEHAVIOR)
        self.assertFalse(spec.requires_dynamic_execution)
        self.assertFalse(spec.requires_hil_approval)

    def test_intent_classification_data_flow(self) -> None:
        spec = self.compiler.compile(
            "Trace data flow from network packet input to sensitive file write sink",
            self.target,
        )
        self.assertEqual(spec.objective_type, InvestigationObjectiveType.DATA_FLOW_TRACING)

    def test_specification_serialization(self) -> None:
        spec = self.compiler.compile("Map all functions and architecture layout", self.target)
        d = spec.to_dict()
        self.assertEqual(d["objective_type"], "ARCHITECTURE_MAPPING")
        self.assertIsInstance(d["candidate_tools"], list)
        self.assertIsInstance(d["questions_to_answer"], list)

    def test_rust_typed_slots_propagate_to_investigation_specification(self) -> None:
        plan = {
            "status": "ok",
            "schema_version": 2,
            "normalized_intent": "map call graph for target ./samples/app.elf within 15 seconds and 8 iterations",
            "objectives": ["ARCHITECTURE_MAPPING"],
            "static_only": True,
            "dynamic_requested": False,
            "dynamic_blocked_by_static_only": False,
            "requires_hil": False,
            "ambiguous": False,
            "alternatives_present": False,
            "requires_clarification": False,
            "target": "./samples/app.elf",
            "target_format": "ELF",
            "target_architecture": "x86_64",
            "requested_evidence": ["CALL_GRAPH", "IMPORTS"],
            "resource_budget": {
                "wall_time_seconds": 15,
                "max_iterations": 8,
                "max_input_bytes": 4096,
                "max_output_bytes": 2048,
                "max_capability_nodes": 1,
            },
            "capability_nodes": ["rust_zero_copy_parser", "whole_binary_indexer"],
            "unresolved": [],
            "assumptions": [],
            "execution_performed": False,
        }
        with patch(
            "reverse_forge.native_rust_bridge.NativeRustAccelerator.native_compile_intent",
            return_value=plan,
        ):
            spec = self.compiler.compile("Map call graph for target ./samples/app.elf", self.target)
        self.assertEqual(spec.budget_seconds, 15.0)
        self.assertEqual(spec.max_iterations, 8)
        self.assertLessEqual(len(spec.candidate_tools), 1)
        self.assertIn("CALL_GRAPH", spec.required_evidence_types)
        self.assertIn("IMPORTS", spec.required_evidence_types)
        self.assertEqual(spec.compiled_intent["target_format"], "ELF")


class TestInvestigationWorkflowEngine(unittest.TestCase):
    """Test suite for 9-Stage Adaptive Investigation Lifecycle and HIL Gating."""

    def test_ambiguous_alternative_intent_cannot_start(self) -> None:
        plan = {
            "status": "ok",
            "normalized_intent": "map architecture or compare binaries",
            "objectives": ["ARCHITECTURE_MAPPING", "BINARY_DIFFING"],
            "static_only": True,
            "dynamic_requested": False,
            "dynamic_blocked_by_static_only": False,
            "requires_hil": False,
            "ambiguous": True,
            "alternatives_present": True,
            "requires_clarification": True,
            "target": None,
            "capability_nodes": ["rust_zero_copy_parser", "whole_binary_indexer"],
            "unresolved": ["Choose one alternative before dispatch."],
            "assumptions": ["No dispatch before operator clarification."],
            "execution_performed": False,
        }
        with patch(
            "reverse_forge.native_rust_bridge.NativeRustAccelerator.native_compile_intent",
            return_value=plan,
        ):
            with self.assertRaisesRegex(ValueError, "intent_requires_operator_clarification"):
                self.engine.create_investigation(
                    "Map architecture or compare binaries", self.target
                )

    def setUp(self) -> None:
        from reverse_forge.authorization import (
            ApprovalIssuer,
            AuthorizationDeniedError,
            CentralAuthorizationBoundary,
            HILKeyRing,
            OperationType,
        )
        from reverse_forge.firebase_sync import UserRole, _create_sealed_user_context

        self.test_key = b"phase42-test-signing-key-0123456789abcdef0123456789abcdef"
        self.key_ring = HILKeyRing.from_single_key(self.test_key, key_id="test-key-inv")
        self.boundary = CentralAuthorizationBoundary(
            signing_key=self.key_ring,
            verify_target_on_disk=True,
        )
        self.issuer = ApprovalIssuer(key_ring=self.key_ring)
        self.analyst = _create_sealed_user_context(
            uid="lead_architect",
            email="lead@example.com",
            role=UserRole.LEAD_ARCHITECT,
            tenant_id="default_tenant",
        )
        self.engine = InvestigationWorkflowEngine(authorization_boundary=self.boundary)
        self.target = "/bin/ls" if os.path.exists("/bin/ls") else __file__

    def test_static_lifecycle_to_completion(self) -> None:
        state = self.engine.create_investigation(
            "Verify input validation checks and bounds sanitization",
            self.target,
        )
        self.assertEqual(state.status, "INITIALIZED")
        self.assertEqual(state.current_stage_idx, 1)

        # Run to completion
        final_state = self.engine.run_to_completion_or_hil(state.investigation_id, max_steps=12)
        self.assertEqual(final_state.status, "COMPLETED")
        self.assertGreater(len(final_state.evidence), 3)
        self.assertGreater(len(final_state.hypotheses), 0)
        self.assertIn("yara_rule", final_state.deliverables)
        self.assertIn("sigma_yaml", final_state.deliverables)

    def test_iteration_budget_stops_before_an_extra_stage(self) -> None:
        state = self.engine.create_investigation("Map the architecture", self.target)
        state.spec.max_iterations = 1
        result = self.engine.run_to_completion_or_hil(state.investigation_id, max_steps=12)
        self.assertEqual(result.status, "FAILED")
        self.assertEqual(result.iteration_count, 1)
        self.assertEqual(result.error, "iteration_budget_exhausted")

    def test_expired_wall_time_budget_blocks_stage_before_side_effects(self) -> None:
        state = self.engine.create_investigation("Map the architecture", self.target)
        state.execution_started_at = "2000-01-01T00:00:00+00:00"
        result = self.engine.execute_next_stage(state.investigation_id)
        self.assertEqual(result.status, "FAILED")
        self.assertEqual(result.iteration_count, 0)
        self.assertEqual(result.error, "wall_time_budget_exhausted")

    def test_wall_time_budget_starts_on_first_execution_not_creation(self) -> None:
        state = self.engine.create_investigation("Map the architecture", self.target)
        state.started_at = "2000-01-01T00:00:00+00:00"
        result = self.engine.execute_next_stage(state.investigation_id)
        self.assertEqual(result.status, "RUNNING")
        self.assertEqual(result.iteration_count, 1)
        self.assertIsNotNone(result.execution_started_at)

    def test_compiled_input_budget_caps_stage_prefix_reads(self) -> None:
        state = self.engine.create_investigation("Map the architecture", self.target)
        state.spec.compiled_intent = {
            "resource_budget": {"max_input_bytes": 32}
        }
        data, scope = self.engine._read_stage_prefix(state, "budget_test", 4096)
        self.assertEqual(len(data), 32)
        self.assertEqual(scope["limit_bytes"], 32)

    def test_hil_safety_gate_blocking_and_approval(self) -> None:
        from reverse_forge.authorization import AuthorizationDeniedError, OperationType

        # Dynamic execution is explicit; crash triage alone remains static by default.
        state = self.engine.create_investigation(
            "Run in sandbox to find root cause of crash and memory fault",
            self.target,
        )
        self.assertTrue(state.spec.requires_dynamic_execution)
        self.assertTrue(state.spec.requires_hil_approval)

        # Run until paused
        paused_state = self.engine.run_to_completion_or_hil(state.investigation_id, max_steps=8)
        self.assertEqual(paused_state.status, "BLOCKED_HIL")
        self.assertIsNotNone(paused_state.hil_pending_request)
        self.assertEqual(paused_state.current_stage_idx, 5)

        # Phase 4.2 invariant: Unverified / missing credentials must fail closed
        with self.assertRaises(AuthorizationDeniedError):
            self.engine.submit_hil_decision(
                state.investigation_id,
                action="dynamic_execution",
                decision="APPROVE_SANDBOXED",
                operator="lead_architect",
            )

        # Operator grants approval with valid cryptographic grant
        grant = self.issuer.issue_grant(
            approver=self.analyst,
            operation=OperationType.DYNAMIC_SANDBOX,
            target_path=state.spec.target_artifact_path,
            target_sha256=state.target_sha256,
            tenant_id="default_tenant",
            parameters={"investigation_id": state.investigation_id, "action": "dynamic_execution"},
        )
        resumed_state = self.engine.submit_hil_decision(
            state.investigation_id,
            action="dynamic_execution",
            decision="APPROVE_SANDBOXED",
            principal=self.analyst,
            approval_grant=grant,
            operator="lead_architect",
        )
        self.assertEqual(resumed_state.status, "RUNNING")
        self.assertEqual(resumed_state.current_stage_idx, 6)

        # Continue execution to completion
        final_state = self.engine.run_to_completion_or_hil(state.investigation_id, max_steps=8)
        self.assertEqual(final_state.status, "COMPLETED")
        self.assertIn("underconstrained_visor", [e.source_tool_id for e in final_state.evidence.values()])

    def test_hil_safety_gate_rejection_static_pivot(self) -> None:
        state = self.engine.create_investigation(
            "Analyze suspicious stealth evasion in binary and execute dynamically in a sandbox",
            self.target,
        )
        paused_state = self.engine.run_to_completion_or_hil(state.investigation_id, max_steps=8)
        self.assertEqual(paused_state.status, "BLOCKED_HIL")

        # Operator rejects dynamic execution -> pivots to static only
        pivoted_state = self.engine.submit_hil_decision(
            state.investigation_id,
            action="dynamic_execution",
            decision="REJECT_STATIC_ONLY",
            operator="security_analyst",
        )
        self.assertEqual(pivoted_state.current_stage_idx, 7) # Slices to stage 7 directly

        final_state = self.engine.run_to_completion_or_hil(state.investigation_id, max_steps=8)
        self.assertEqual(final_state.status, "COMPLETED")
        # Ensure underconstrained_visor was NEVER executed
        self.assertNotIn("underconstrained_visor", [e.source_tool_id for e in final_state.evidence.values()])


    def test_suspicious_behavior_remains_static_without_explicit_runtime_request(self) -> None:
        state = self.engine.create_investigation(
            "Analyze suspicious stealth evasion in binary",
            self.target,
        )
        self.assertFalse(state.spec.requires_dynamic_execution)
        self.assertFalse(state.spec.requires_hil_approval)
        final_state = self.engine.run_to_completion_or_hil(state.investigation_id, max_steps=8)
        self.assertEqual(final_state.status, "COMPLETED")
        self.assertNotIn(
            "underconstrained_visor",
            [item.source_tool_id for item in final_state.evidence.values()],
        )


class TestRustNativeIntentEngineFFI(unittest.TestCase):
    """Test C-ABI FFI integration with the compiled Rust shared library."""

    def setUp(self) -> None:
        lib_path = os.path.join(
            os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
            "rust_core",
            "target",
            "release",
            "libreverse_forge_core.so",
        )
        self.lib_path = lib_path
        self.has_lib = os.path.exists(lib_path)

    def test_rust_intent_classifier_ffi(self) -> None:
        if not self.has_lib:
            self.skipTest(f"Compiled Rust shared library not found: {self.lib_path}")

        lib = ctypes.CDLL(self.lib_path)
        lib.rf_rust_intent_classify.argtypes = [
            ctypes.c_char_p,
            ctypes.c_size_t,
            ctypes.c_char_p,
            ctypes.c_size_t,
        ]
        lib.rf_rust_intent_classify.restype = ctypes.c_size_t

        intent = b"Find buffer overflow vulnerability in memory processing"
        out_buf = ctypes.create_string_buffer(512)
        ret_len = lib.rf_rust_intent_classify(intent, len(intent), out_buf, 512)

        self.assertGreater(ret_len, 0)
        res_json = json.loads(out_buf.value.decode("utf-8"))
        self.assertEqual(res_json["objective"], "VULNERABILITY_RESEARCH")
        self.assertGreater(res_json["match_score"], 0.6)
        self.assertEqual(res_json["score_semantics"], "heuristic_keyword_match")
        self.assertFalse(res_json["confidence_calibrated"])


class TestIntentRESTApiEndpoints(unittest.TestCase):
    """Test suite for GUI Server REST API endpoints."""

    @classmethod
    def setUpClass(cls) -> None:
        import threading
        from reverse_forge.gui_server import GUIWorkbenchHandler, ThreadedServer
        cls.server = ThreadedServer(("127.0.0.1", 0), GUIWorkbenchHandler)
        cls.port = cls.server.server_address[1]
        from reverse_forge.firebase_sync import firebase_sync, jwt
        cls.jwt_secret = "intent_rest_api_test_secret_32_bytes_minimum!!"
        firebase_sync.auth.verification_key = cls.jwt_secret
        firebase_sync.auth.allowed_algorithms = ["HS256"]
        cls.auth_token = jwt.encode(
            {
                "sub": "intent-api-analyst",
                "email": "intent-api-analyst@local.test",
                "role": "ANALYST",
                "tenant_id": "default_tenant",
                "iss": firebase_sync.auth.expected_issuer,
                "aud": firebase_sync.auth.expected_audience,
                "exp": time.time() + 3600,
            },
            cls.jwt_secret,
            algorithm="HS256",
        )
        cls.thread = threading.Thread(target=cls.server.serve_forever, daemon=True)
        cls.thread.start()
        cls.base_url = f"http://127.0.0.1:{cls.port}"
        cls.origin = cls.base_url

    @classmethod
    def tearDownClass(cls) -> None:
        cls.server.shutdown()
        cls.server.server_close()

    def test_get_capabilities_api(self) -> None:
        import urllib.request
        req = urllib.request.Request(f"{self.base_url}/api/capabilities")
        req.add_header("Origin", self.origin)
        with urllib.request.urlopen(req) as resp:
            self.assertEqual(resp.status, 200)
            data = json.loads(resp.read().decode("utf-8"))
            self.assertEqual(data["status"], "ok")
            self.assertGreaterEqual(data["total_capabilities"], 10)

    def test_post_investigate_compile_api(self) -> None:
        import urllib.request
        req = urllib.request.Request(
            f"{self.base_url}/api/investigate/compile",
            data=json.dumps({
                "intent": "Find buffer overflow in stack memory",
                "path": "/bin/ls"
            }).encode("utf-8"),
            headers={"Content-Type": "application/json", "Origin": self.origin, "Authorization": f"Bearer {self.auth_token}"}
        )
        with urllib.request.urlopen(req) as resp:
            self.assertEqual(resp.status, 200)
            data = json.loads(resp.read().decode("utf-8"))
            self.assertEqual(data["status"], "ok")
            self.assertEqual(data["spec"]["objective_type"], "VULNERABILITY_RESEARCH")

    def test_investigation_status_is_owner_only_within_tenant(self) -> None:
        import urllib.request
        from reverse_forge.firebase_sync import firebase_sync, jwt

        start_req = urllib.request.Request(
            f"{self.base_url}/api/investigate/start",
            data=json.dumps({"intent": "map architecture", "path": "/bin/ls"}).encode("utf-8"),
            headers={
                "Content-Type": "application/json",
                "Origin": self.origin,
                "Authorization": f"Bearer {self.auth_token}",
            },
        )
        with urllib.request.urlopen(start_req) as response:
            investigation_id = json.loads(response.read().decode("utf-8"))["investigation_id"]

        other_token = jwt.encode(
            {
                "sub": "different-analyst",
                "email": "different-analyst@local.test",
                "role": "ANALYST",
                "tenant_id": "default_tenant",
                "iss": firebase_sync.auth.expected_issuer,
                "aud": firebase_sync.auth.expected_audience,
                "exp": time.time() + 3600,
            },
            self.jwt_secret,
            algorithm="HS256",
        )
        status_req = urllib.request.Request(
            f"{self.base_url}/api/investigate/status?id={investigation_id}",
            headers={
                "Origin": self.origin,
                "Authorization": f"Bearer {other_token}",
            },
        )
        with self.assertRaises(urllib.error.HTTPError) as error:
            urllib.request.urlopen(status_req)
        self.assertEqual(error.exception.code, 404)

    def test_post_investigate_start_and_status_api(self) -> None:
        import urllib.request
        req = urllib.request.Request(
            f"{self.base_url}/api/investigate/start",
            data=json.dumps({
                "intent": "Map important functions and architecture layout",
                "path": "/bin/ls"
            }).encode("utf-8"),
            headers={
                "Content-Type": "application/json",
                "Origin": self.origin,
                "Authorization": f"Bearer {self.auth_token}",
            }
        )
        with urllib.request.urlopen(req) as resp:
            self.assertEqual(resp.status, 200)
            data = json.loads(resp.read().decode("utf-8"))
            self.assertEqual(data["status"], "ok")
            inv_id = data["investigation_id"]

        # Check status
        st_req = urllib.request.Request(f"{self.base_url}/api/investigate/status?id={inv_id}")
        st_req.add_header("Origin", self.origin)
        st_req.add_header("Authorization", f"Bearer {self.auth_token}")
        with urllib.request.urlopen(st_req) as resp:
            self.assertEqual(resp.status, 200)
            st_data = json.loads(resp.read().decode("utf-8"))
            self.assertEqual(st_data["status"], "ok")
            self.assertEqual(st_data["state"]["investigation_id"], inv_id)


if __name__ == "__main__":
    unittest.main()

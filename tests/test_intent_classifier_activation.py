import unittest
from unittest.mock import patch

from reverse_forge.intent_engine import IntentCompiler, InvestigationObjectiveType


def rust_plan(objectives, *, static_only=True, dynamic_requested=False,
              blocked=False, requires_hil=False, ambiguous=False,
              alternatives=False, unresolved=None, capability_nodes=None,
              resource_budget=None):
    return {
        "status": "ok",
        "normalized_intent": "test request",
        "objectives": objectives,
        "static_only": static_only,
        "dynamic_requested": dynamic_requested,
        "dynamic_blocked_by_static_only": blocked,
        "requires_hil": requires_hil,
        "ambiguous": ambiguous,
        "alternatives_present": alternatives,
        "requires_clarification": alternatives,
        "target": None,
        "capability_nodes": capability_nodes or [
            "rust_zero_copy_parser", "whole_binary_indexer",
            "ghidra_pcode_ssa", "datalog_vsa_taint",
        ],
        "resource_budget": resource_budget or {
            "wall_time_seconds": 60, "max_iterations": 25,
            "max_input_bytes": 16 * 1024 * 1024,
            "max_output_bytes": 4 * 1024 * 1024,
            "max_capability_nodes": 32,
        },
        "unresolved": unresolved or [],
        "assumptions": ["Rust grammar compiler test fixture"],
        "execution_performed": False,
    }


class IntentCompilerRustAuthorityTests(unittest.TestCase):
    def test_rust_compiler_is_consulted_before_legacy_classifier(self):
        compiler = IntentCompiler()
        with patch(
            "reverse_forge.native_rust_bridge.NativeRustAccelerator.native_compile_intent",
            return_value=rust_plan(["VULNERABILITY_RESEARCH"]),
        ) as native, patch(
            "reverse_forge.native_rust_bridge.NativeRustAccelerator.native_classify_intent"
        ) as legacy:
            result = compiler.compile("buffer overflow analysis", "/tmp/sample")
        native.assert_called_once_with("buffer overflow analysis")
        legacy.assert_not_called()
        self.assertEqual(result.objective_type, InvestigationObjectiveType.VULNERABILITY_RESEARCH)
        self.assertIn("rust_zero_copy_parser", result.candidate_tools)
        self.assertEqual(result.compiled_intent["status"], "ok")

    def test_general_recon_fallback_does_not_force_operator_clarification(self):
        plan = rust_plan(
            ["GENERAL_RECON"],
            ambiguous=True,
            unresolved=["No supported objective phrase was recognized; general reconnaissance is a conservative fallback."],
        )
        with patch(
            "reverse_forge.native_rust_bridge.NativeRustAccelerator.native_compile_intent",
            return_value=plan,
        ):
            result = IntentCompiler().compile("analyze this artifact", "/tmp/sample")
        self.assertFalse(result.compiled_intent["requires_clarification"])
        self.assertTrue(any("general reconnaissance" in item for item in result.remaining_uncertainties))

    def test_rust_plan_preserves_multi_objective_ambiguity(self):
        plan = rust_plan(
            ["ARCHITECTURE_MAPPING", "BINARY_DIFFING"],
            ambiguous=True,
            alternatives=True,
            unresolved=["Choose one alternative before dispatch."],
        )
        with patch(
            "reverse_forge.native_rust_bridge.NativeRustAccelerator.native_compile_intent",
            return_value=plan,
        ):
            result = IntentCompiler().compile("map architecture or compare binaries", "/tmp/sample")
        self.assertEqual(result.objective_type, InvestigationObjectiveType.ARCHITECTURE_MAPPING)
        self.assertIn("Choose one alternative before dispatch.", result.remaining_uncertainties)
        self.assertEqual(result.compiled_intent["alternatives_present"], True)

    def test_explicit_dynamic_intent_requires_hil(self):
        plan = rust_plan(
            ["SUSPICIOUS_BEHAVIOR"],
            static_only=False,
            dynamic_requested=True,
            requires_hil=True,
        )
        with patch(
            "reverse_forge.native_rust_bridge.NativeRustAccelerator.native_compile_intent",
            return_value=plan,
        ):
            result = IntentCompiler().compile("run in sandbox and inspect malware", "/tmp/sample")
        self.assertTrue(result.requires_dynamic_execution)
        self.assertTrue(result.requires_hil_approval)

    def test_static_only_constraint_blocks_dynamic_execution(self):
        plan = rust_plan(
            ["DATA_FLOW_TRACING"],
            static_only=True,
            dynamic_requested=True,
            blocked=True,
            requires_hil=False,
            ambiguous=True,
            unresolved=["Dynamic execution blocked by static-only constraint."],
        )
        with patch(
            "reverse_forge.native_rust_bridge.NativeRustAccelerator.native_compile_intent",
            return_value=plan,
        ):
            result = IntentCompiler().compile("trace data flow static only", "/tmp/sample")
        self.assertFalse(result.requires_dynamic_execution)
        self.assertFalse(result.requires_hil_approval)
        self.assertTrue(any("blocked" in item.lower() for item in result.remaining_uncertainties))

    def test_available_but_failed_rust_compiler_does_not_fall_back(self):
        from reverse_forge.native_rust_bridge import NativeIntentCompilerError

        with patch(
            "reverse_forge.native_rust_bridge.NativeRustAccelerator.native_compile_intent",
            side_effect=NativeIntentCompilerError("invalid native plan"),
        ):
            with self.assertRaisesRegex(ValueError, "Rust intent compilation failed closed"):
                IntentCompiler().compile("buffer overflow analysis", "/tmp/sample")

    def test_unavailable_rust_compiler_uses_compatibility_fallback(self):
        with patch(
            "reverse_forge.native_rust_bridge.NativeRustAccelerator.native_compile_intent",
            return_value=None,
        ):
            result = IntentCompiler().compile("buffer overflow analysis", "/tmp/sample")
        self.assertEqual(result.objective_type, InvestigationObjectiveType.VULNERABILITY_RESEARCH)
        self.assertFalse(result.compiled_intent)

    def test_artifact_modification_requires_hil_without_dynamic_execution(self):
        plan = rust_plan(
            ["BINARY_DIFFING"],
            static_only=False,
            dynamic_requested=False,
            requires_hil=True,
            capability_nodes=["rust_zero_copy_parser"],
        )
        with patch(
            "reverse_forge.native_rust_bridge.NativeRustAccelerator.native_compile_intent",
            return_value=plan,
        ):
            result = IntentCompiler().compile("patch the binary", "/tmp/sample")
        self.assertFalse(result.requires_dynamic_execution)
        self.assertTrue(result.requires_hil_approval)

    def test_hil_capability_is_excluded_from_static_only_plan(self):
        plan = rust_plan(
            ["SUSPICIOUS_BEHAVIOR"],
            static_only=True,
            requires_hil=False,
            capability_nodes=["frida_dbi_tracer"],
        )
        with patch(
            "reverse_forge.native_rust_bridge.NativeRustAccelerator.native_compile_intent",
            return_value=plan,
        ):
            result = IntentCompiler().compile("inspect suspicious behavior statically", "/tmp/sample")
        self.assertEqual(result.candidate_tools, [])
        self.assertTrue(result.compiled_intent["requires_clarification"])
        self.assertTrue(any("excluded by the static-only" in item for item in result.remaining_uncertainties))
        self.assertFalse(result.requires_hil_approval)

    def test_hil_capability_is_selected_as_hil_gated_when_static_only_is_disabled(self):
        plan = rust_plan(
            ["SUSPICIOUS_BEHAVIOR"],
            static_only=False,
            requires_hil=False,
            capability_nodes=["frida_dbi_tracer"],
        )
        with patch(
            "reverse_forge.native_rust_bridge.NativeRustAccelerator.native_compile_intent",
            return_value=plan,
        ):
            result = IntentCompiler().compile("inspect suspicious behavior", "/tmp/sample")
        self.assertIn("frida_dbi_tracer", result.candidate_tools)
        self.assertFalse(result.requires_dynamic_execution)
        self.assertTrue(result.requires_hil_approval)

    def test_capability_budget_fails_closed_instead_of_truncating(self):
        plan = rust_plan(
            ["ARCHITECTURE_MAPPING"],
            static_only=True,
            capability_nodes=[
                "rust_zero_copy_parser", "whole_binary_indexer",
                "ghidra_pcode_ssa", "datalog_vsa_taint",
            ],
            resource_budget={
                "wall_time_seconds": 60, "max_iterations": 25,
                "max_input_bytes": 16 * 1024 * 1024,
                "max_output_bytes": 4 * 1024 * 1024,
                "max_capability_nodes": 1,
            },
        )
        with patch(
            "reverse_forge.native_rust_bridge.NativeRustAccelerator.native_compile_intent",
            return_value=plan,
        ):
            result = IntentCompiler().compile("map architecture", "/tmp/sample")
        self.assertEqual(result.candidate_tools, [])
        self.assertTrue(any("exceeds the 1-node budget" in item for item in result.remaining_uncertainties))

    def test_capability_dependencies_are_topologically_resolved(self):
        class Capability:
            def __init__(self, dependencies=()):
                self.dependencies = list(dependencies)
                self.supported_formats = ["*"]
                self.supported_architectures = ["*"]
                self.requires_hil = False
                self.is_sandboxed = True
                self.security_review_status = "SAFE_IN_PROCESS"

        class Registry:
            def __init__(self):
                self.tools = {
                    "root": Capability(["dependency"]),
                    "dependency": Capability(),
                }

            def get_tool(self, tool_id):
                return self.tools.get(tool_id)

        plan = rust_plan(
            ["ARCHITECTURE_MAPPING"],
            static_only=True,
            capability_nodes=["root"],
        )
        with patch(
            "reverse_forge.native_rust_bridge.NativeRustAccelerator.native_compile_intent",
            return_value=plan,
        ):
            result = IntentCompiler(registry=Registry()).compile("map architecture", "/tmp/sample")
        self.assertEqual(result.candidate_tools, ["dependency", "root"])

    def test_capability_dependency_cycle_fails_closed(self):
        class Capability:
            def __init__(self, dependencies=()):
                self.dependencies = list(dependencies)
                self.supported_formats = ["*"]
                self.supported_architectures = ["*"]
                self.requires_hil = False
                self.is_sandboxed = True
                self.security_review_status = "VERIFIED_SECURE"

        class Registry:
            def __init__(self):
                self.tools = {
                    "root": Capability(["dependency"]),
                    "dependency": Capability(["root"]),
                }

            def get_tool(self, tool_id):
                return self.tools.get(tool_id)

        plan = rust_plan(["ARCHITECTURE_MAPPING"], capability_nodes=["root"])
        with patch(
            "reverse_forge.native_rust_bridge.NativeRustAccelerator.native_compile_intent",
            return_value=plan,
        ):
            result = IntentCompiler(registry=Registry()).compile("map architecture", "/tmp/sample")
        self.assertEqual(result.candidate_tools, [])
        self.assertTrue(any("dependency cycle" in item for item in result.remaining_uncertainties))

    def test_static_data_flow_trace_does_not_request_dynamic_execution(self):
        with patch(
            "reverse_forge.native_rust_bridge.NativeRustAccelerator.native_compile_intent",
            return_value=None,
        ):
            result = IntentCompiler().compile("trace data flow from socket to memcpy", "/tmp/sample")
        self.assertEqual(result.objective_type, InvestigationObjectiveType.DATA_FLOW_TRACING)
        self.assertFalse(result.requires_dynamic_execution)
        self.assertFalse(result.requires_hil_approval)


if __name__ == "__main__":
    unittest.main()

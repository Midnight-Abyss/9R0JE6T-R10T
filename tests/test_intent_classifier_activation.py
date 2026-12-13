import unittest
from unittest.mock import patch

from reverse_forge.intent_engine import IntentCompiler, InvestigationObjectiveType


def rust_plan(objectives, *, static_only=True, dynamic_requested=False,
              blocked=False, requires_hil=False, ambiguous=False,
              alternatives=False, unresolved=None):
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
        "capability_nodes": [
            "rust_zero_copy_parser", "whole_binary_indexer",
            "ghidra_pcode_ssa", "datalog_vsa_taint",
        ],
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

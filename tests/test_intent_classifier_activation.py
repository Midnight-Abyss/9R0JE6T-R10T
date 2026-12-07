import unittest
from unittest.mock import patch

from reverse_forge.intent_engine import (
    IntentCompiler,
    InvestigationObjectiveType,
    shadow_classifier_telemetry,
)


class IntentClassifierActivationTests(unittest.TestCase):
    def setUp(self):
        shadow_classifier_telemetry.reset()

    def test_default_is_python_only_and_does_not_query_bridge(self):
        compiler = IntentCompiler()
        self.assertFalse(compiler.shadow_enabled)
        self.assertFalse(compiler.native_authoritative)

        with patch(
            "reverse_forge.native_rust_bridge.NativeRustAccelerator.has_native_intent_classifier"
        ) as available:
            result = compiler.compile("buffer overflow analysis", "/tmp/sample")
        available.assert_not_called()
        self.assertEqual(
            result.objective_type,
            InvestigationObjectiveType.VULNERABILITY_RESEARCH,
        )

    @patch(
        "reverse_forge.native_rust_bridge.NativeRustAccelerator.has_native_intent_classifier",
        return_value=True,
    )
    @patch(
        "reverse_forge.native_rust_bridge.NativeRustAccelerator.native_classify_intent",
        return_value={"objective": "CONFIG_EXTRACTION", "confidence": 0.95},
    )
    def test_shadow_mode_keeps_python_authority(self, native, available):
        compiler = IntentCompiler(shadow_enabled=True)
        result = compiler.compile("buffer overflow analysis", "/tmp/sample")

        self.assertEqual(
            result.objective_type,
            InvestigationObjectiveType.VULNERABILITY_RESEARCH,
        )
        native.assert_called_once()
        self.assertEqual(
            shadow_classifier_telemetry.snapshot()["outcomes"]["disagreement"], 1
        )

    @patch(
        "reverse_forge.native_rust_bridge.NativeRustAccelerator.has_native_intent_classifier",
        return_value=True,
    )
    @patch(
        "reverse_forge.native_rust_bridge.NativeRustAccelerator.native_classify_intent",
        return_value={"objective": "CONFIG_EXTRACTION", "confidence": 0.95},
    )
    def test_native_authoritative_uses_valid_rust_objective(self, native, available):
        compiler = IntentCompiler(native_authoritative=True)
        result = compiler.compile("buffer overflow analysis", "/tmp/sample")

        self.assertEqual(
            result.objective_type,
            InvestigationObjectiveType.CONFIG_EXTRACTION,
        )
        native.assert_called_once()

    @patch(
        "reverse_forge.native_rust_bridge.NativeRustAccelerator.has_native_intent_classifier",
        return_value=False,
    )
    @patch(
        "reverse_forge.native_rust_bridge.NativeRustAccelerator.native_classify_intent"
    )
    def test_unavailable_backend_falls_back_to_python(self, native, available):
        compiler = IntentCompiler(native_authoritative=True)
        result = compiler.compile("buffer overflow analysis", "/tmp/sample")

        self.assertEqual(
            result.objective_type,
            InvestigationObjectiveType.VULNERABILITY_RESEARCH,
        )
        native.assert_not_called()

    @patch(
        "reverse_forge.native_rust_bridge.NativeRustAccelerator.has_native_intent_classifier",
        return_value=True,
    )
    @patch(
        "reverse_forge.native_rust_bridge.NativeRustAccelerator.native_classify_intent",
        return_value={"objective": "NOT_A_REAL_OBJECTIVE", "confidence": 0.99},
    )
    def test_invalid_objective_falls_back_to_python(self, native, available):
        compiler = IntentCompiler(native_authoritative=True)
        result = compiler.compile("buffer overflow analysis", "/tmp/sample")

        self.assertEqual(
            result.objective_type,
            InvestigationObjectiveType.VULNERABILITY_RESEARCH,
        )

    @patch(
        "reverse_forge.native_rust_bridge.NativeRustAccelerator.has_native_intent_classifier",
        return_value=True,
    )
    @patch(
        "reverse_forge.native_rust_bridge.NativeRustAccelerator.native_classify_intent",
        side_effect=RuntimeError("simulated native failure"),
    )
    def test_native_exception_falls_back_to_python(self, native, available):
        compiler = IntentCompiler(native_authoritative=True)
        result = compiler.compile("buffer overflow analysis", "/tmp/sample")

        self.assertEqual(
            result.objective_type,
            InvestigationObjectiveType.VULNERABILITY_RESEARCH,
        )

    @patch(
        "reverse_forge.native_rust_bridge.NativeRustAccelerator.has_native_intent_classifier",
        return_value=True,
    )
    @patch(
        "reverse_forge.native_rust_bridge.NativeRustAccelerator.native_classify_intent",
        return_value={"objective": "CONFIG_EXTRACTION", "confidence": 0.95},
    )
    def test_both_modes_share_one_native_call(self, native, available):
        compiler = IntentCompiler(
            shadow_enabled=True,
            native_authoritative=True,
        )
        result = compiler.compile("buffer overflow analysis", "/tmp/sample")

        self.assertEqual(
            result.objective_type,
            InvestigationObjectiveType.CONFIG_EXTRACTION,
        )
        native.assert_called_once()
        self.assertEqual(
            shadow_classifier_telemetry.snapshot()["outcomes"]["disagreement"], 1
        )

    @patch(
        "reverse_forge.native_rust_bridge.NativeRustAccelerator.ensure_compiled",
        side_effect=AssertionError("implicit compilation is forbidden"),
    )
    def test_classifier_path_never_calls_ensure_compiled(self, ensure_compiled):
        compiler = IntentCompiler(native_authoritative=True)
        result = compiler.compile("buffer overflow analysis", "/tmp/sample")
        self.assertEqual(
            result.objective_type,
            InvestigationObjectiveType.VULNERABILITY_RESEARCH,
        )
        ensure_compiled.assert_not_called()


if __name__ == "__main__":
    unittest.main()

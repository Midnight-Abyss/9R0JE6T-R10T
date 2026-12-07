import unittest
from unittest.mock import patch

from reverse_forge.intent_engine import (
    IntentCompiler,
    InvestigationObjectiveType,
    shadow_classifier_telemetry,
)


class ShadowClassifierTests(unittest.TestCase):
    def setUp(self):
        shadow_classifier_telemetry.reset()
        self.compiler = IntentCompiler()

    @patch("reverse_forge.native_rust_bridge.NativeRustAccelerator.has_native_intent_classifier", return_value=True)
    @patch("reverse_forge.native_rust_bridge.NativeRustAccelerator.native_classify_intent")
    def test_agreement_does_not_change_python_result(self, native, available):
        native.return_value = {
            "objective": "VULNERABILITY_RESEARCH",
            "confidence": 0.95,
        }
        python_result = InvestigationObjectiveType.VULNERABILITY_RESEARCH
        self.compiler._shadow_classify_objective("buffer overflow", python_result)
        self.assertEqual(python_result, InvestigationObjectiveType.VULNERABILITY_RESEARCH)

    @patch("reverse_forge.native_rust_bridge.NativeRustAccelerator.has_native_intent_classifier", return_value=True)
    @patch("reverse_forge.native_rust_bridge.NativeRustAccelerator.native_classify_intent")
    def test_disagreement_does_not_change_python_result(self, native, available):
        native.return_value = {
            "objective": "CONFIG_EXTRACTION",
            "confidence": 0.70,
        }
        python_result = InvestigationObjectiveType.VULNERABILITY_RESEARCH
        self.compiler._shadow_classify_objective("buffer overflow", python_result)
        self.assertEqual(python_result, InvestigationObjectiveType.VULNERABILITY_RESEARCH)

    @patch("reverse_forge.native_rust_bridge.NativeRustAccelerator.has_native_intent_classifier", return_value=False)
    @patch("reverse_forge.native_rust_bridge.NativeRustAccelerator.native_classify_intent")
    def test_unavailable_native_backend_is_skipped(self, native, available):
        self.compiler._shadow_classify_objective(
            "inspect binary", InvestigationObjectiveType.GENERAL_RECON
        )
        native.assert_not_called()

    @patch("reverse_forge.native_rust_bridge.NativeRustAccelerator.has_native_intent_classifier", return_value=True)
    @patch("reverse_forge.native_rust_bridge.NativeRustAccelerator.native_classify_intent", side_effect=RuntimeError("simulated"))
    def test_native_exception_does_not_escape(self, native, available):
        self.compiler._shadow_classify_objective(
            "inspect binary", InvestigationObjectiveType.GENERAL_RECON
        )


    @patch("reverse_forge.native_rust_bridge.NativeRustAccelerator.has_native_intent_classifier", return_value=True)
    @patch("reverse_forge.native_rust_bridge.NativeRustAccelerator.native_classify_intent")
    def test_agreement_is_recorded_with_latency(self, native, available):
        native.return_value = {"objective": "VULNERABILITY_RESEARCH", "confidence": 0.95}
        self.compiler._shadow_classify_objective("buffer overflow", InvestigationObjectiveType.VULNERABILITY_RESEARCH)
        snap = shadow_classifier_telemetry.snapshot()
        self.assertEqual(snap["outcomes"]["agreement"], 1)
        self.assertEqual(snap["native_latency_ms"]["count"], 1)

    @patch("reverse_forge.native_rust_bridge.NativeRustAccelerator.has_native_intent_classifier", return_value=True)
    @patch("reverse_forge.native_rust_bridge.NativeRustAccelerator.native_classify_intent")
    def test_disagreement_is_recorded(self, native, available):
        native.return_value = {"objective": "CONFIG_EXTRACTION", "confidence": 0.70}
        self.compiler._shadow_classify_objective("buffer overflow", InvestigationObjectiveType.VULNERABILITY_RESEARCH)
        self.assertEqual(shadow_classifier_telemetry.snapshot()["outcomes"]["disagreement"], 1)

    @patch("reverse_forge.native_rust_bridge.NativeRustAccelerator.has_native_intent_classifier", return_value=False)
    def test_backend_unavailable_is_recorded(self, available):
        self.compiler._shadow_classify_objective("inspect binary", InvestigationObjectiveType.GENERAL_RECON)
        snap = shadow_classifier_telemetry.snapshot()
        self.assertEqual(snap["outcomes"]["backend_unavailable"], 1)
        self.assertEqual(snap["native_latency_ms"]["count"], 0)

    @patch("reverse_forge.native_rust_bridge.NativeRustAccelerator.has_native_intent_classifier", return_value=True)
    @patch("reverse_forge.native_rust_bridge.NativeRustAccelerator.native_classify_intent", return_value=None)
    def test_invalid_result_is_recorded(self, native, available):
        self.compiler._shadow_classify_objective("inspect binary", InvestigationObjectiveType.GENERAL_RECON)
        self.assertEqual(shadow_classifier_telemetry.snapshot()["outcomes"]["invalid_result"], 1)

    @patch("reverse_forge.native_rust_bridge.NativeRustAccelerator.has_native_intent_classifier", return_value=True)
    @patch("reverse_forge.native_rust_bridge.NativeRustAccelerator.native_classify_intent", side_effect=RuntimeError("simulated"))
    def test_exception_is_recorded(self, native, available):
        self.compiler._shadow_classify_objective("inspect binary", InvestigationObjectiveType.GENERAL_RECON)
        snap = shadow_classifier_telemetry.snapshot()
        self.assertEqual(snap["outcomes"]["exception"], 1)
        self.assertEqual(snap["native_latency_ms"]["count"], 1)

    def test_snapshot_is_aggregate_only(self):
        snap = shadow_classifier_telemetry.snapshot()
        self.assertEqual(set(snap), {"outcomes", "total_events", "native_latency_ms"})
        self.assertNotIn("intent", str(snap).lower())

    def test_concurrent_updates(self):
        import threading
        workers, iterations = 12, 250
        threads = [
            threading.Thread(target=lambda: [
                shadow_classifier_telemetry.record("agreement", 1000)
                for _ in range(iterations)
            ])
            for _ in range(workers)
        ]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join()
        snap = shadow_classifier_telemetry.snapshot()
        expected = workers * iterations
        self.assertEqual(snap["outcomes"]["agreement"], expected)
        self.assertEqual(snap["native_latency_ms"]["count"], expected)

    def test_reset_clears_metrics(self):
        shadow_classifier_telemetry.record("agreement", 5000)
        shadow_classifier_telemetry.reset()
        snap = shadow_classifier_telemetry.snapshot()
        self.assertEqual(snap["total_events"], 0)
        self.assertEqual(snap["native_latency_ms"]["count"], 0)

if __name__ == "__main__":
    unittest.main()

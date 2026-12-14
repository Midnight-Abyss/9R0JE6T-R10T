import ctypes
import json
import os
import unittest
from unittest import mock

from reverse_forge.native_rust_bridge import (
    BackendExecutionMode,
    NativeRustAccelerator,
)


class FakeClassifier:
    def __init__(self, payload=None, reported_length=None):
        self.payload = payload
        self.reported_length = reported_length
        self.argtypes = None
        self.restype = None

    def __call__(self, input_ptr, input_len, output_ptr, output_capacity):
        if self.payload is None:
            return 0
        data = self.payload
        copied = min(len(data), output_capacity - 1)
        ctypes.memmove(output_ptr, data, copied)
        ctypes.memset(ctypes.cast(output_ptr, ctypes.c_void_p).value + copied, 0, 1)
        return self.reported_length if self.reported_length is not None else copied


class FakeCompiler:
    def __init__(self, payload):
        self.payload = payload
        self.argtypes = None
        self.restype = None

    def __call__(self, input_ptr, input_len, output_ptr, output_capacity):
        copied = min(len(self.payload), output_capacity - 1)
        ctypes.memmove(output_ptr, self.payload, copied)
        ctypes.memset(ctypes.cast(output_ptr, ctypes.c_void_p).value + copied, 0, 1)
        return copied


class FakeFunction:
    def __init__(self):
        self.argtypes = None
        self.restype = None

    def __call__(self, *args):
        return 0


class FakeLibrary:
    def __init__(self, classifier, compiler=None):
        self.rf_rust_intent_classify = classifier
        if compiler is not None:
            self.rf_rust_intent_compile = compiler
        self.rf_rust_entropy = FakeFunction()
        self.rf_rust_flirt_crc16 = FakeFunction()
        self.rf_rust_fnv1a_64 = FakeFunction()
        self.rf_rust_visor_exec = FakeFunction()
        self.rf_rust_pcode_decompile = FakeFunction()


class TestNativeIntentClassifierBridge(unittest.TestCase):
    def setUp(self):
        self.old_lib = NativeRustAccelerator._lib
        self.old_backend = NativeRustAccelerator._current_backend
        self.old_quarantined = NativeRustAccelerator._native_isolation_quarantined
        NativeRustAccelerator._native_isolation_quarantined = False
        self._isolation_env = mock.patch.dict(
            os.environ, {"MORROW_NATIVE_ISOLATION": "0"}
        )
        self._isolation_env.start()

    def tearDown(self):
        NativeRustAccelerator._lib = self.old_lib
        NativeRustAccelerator._current_backend = self.old_backend
        NativeRustAccelerator._native_isolation_quarantined = self.old_quarantined
        self._isolation_env.stop()

    def activate(self, payload, reported_length=None, backend=BackendExecutionMode.RUST_NATIVE):
        fn = FakeClassifier(payload, reported_length)
        NativeRustAccelerator._lib = FakeLibrary(fn)
        NativeRustAccelerator._current_backend = backend
        return fn

    def test_valid_rust_response(self):
        self.activate(
            b'{"objective":"VULNERABILITY_RESEARCH","confidence":0.95,"match_score":0.95,"score_semantics":"heuristic_keyword_match","confidence_calibrated":false}'
        )
        result = NativeRustAccelerator.native_classify_intent("find vulnerable input handling")
        self.assertEqual(result, {
            "objective": "VULNERABILITY_RESEARCH",
            "confidence": 0.95,
            "match_score": 0.95,
            "score_semantics": "heuristic_keyword_match",
            "confidence_calibrated": False,
        })

    def test_legacy_confidence_is_explicitly_unqualified(self):
        self.activate(b'{"objective":"GENERAL_RECON","confidence":0.5}')
        result = NativeRustAccelerator.native_classify_intent("inspect binary")
        self.assertEqual(result["score_semantics"], "legacy_unqualified_confidence")
        self.assertFalse(result["confidence_calibrated"])
        self.assertEqual(result["match_score"], 0.5)

    def test_calibrated_claim_is_rejected_for_heuristic_classifier(self):
        self.activate(
            b'{"objective":"GENERAL_RECON","confidence":0.5,"match_score":0.5,"score_semantics":"heuristic_keyword_match","confidence_calibrated":true}'
        )
        self.assertIsNone(NativeRustAccelerator.native_classify_intent("inspect binary"))

    def test_classifier_signature_binding(self):
        fn = FakeClassifier(b'{"objective":"GENERAL_RECON","confidence":0.5}')
        lib = FakeLibrary(fn)
        # Verify the optional ABI types are the declared ctypes contract.
        NativeRustAccelerator._bind_signatures(lib)
        self.assertEqual(len(fn.argtypes), 4)
        self.assertIs(fn.restype, ctypes.c_size_t)

    def test_c_fallback_is_not_allowed_to_use_classifier(self):
        self.activate(
            b'{"objective":"GENERAL_RECON","confidence":0.5}',
            backend=BackendExecutionMode.C_FALLBACK,
        )
        self.assertFalse(NativeRustAccelerator.has_native_intent_classifier())
        self.assertIsNone(NativeRustAccelerator.native_classify_intent("inspect binary"))

    def test_malformed_json_rejected(self):
        self.activate(b'not-json')
        self.assertIsNone(NativeRustAccelerator.native_classify_intent("inspect binary"))

    def test_truncated_response_rejected(self):
        self.activate(b'{"objective":"GENERAL_RECON","confidence":0.5}', 4095)
        self.assertIsNone(NativeRustAccelerator.native_classify_intent("inspect binary"))

    def test_unknown_objective_rejected(self):
        self.activate(b'{"objective":"UNKNOWN","confidence":0.5}')
        self.assertIsNone(NativeRustAccelerator.native_classify_intent("inspect binary"))

    def test_invalid_confidence_rejected(self):
        for confidence in ("NaN", "1.5", "-0.1", "true"):
            with self.subTest(confidence=confidence):
                payload = (
                    '{"objective":"GENERAL_RECON","confidence":'
                    + confidence + '}'
                ).encode()
                self.activate(payload)
                self.assertIsNone(
                    NativeRustAccelerator.native_classify_intent("inspect binary")
                )

    def test_empty_and_oversized_input_rejected(self):
        self.activate(b'{"objective":"GENERAL_RECON","confidence":0.5}')
        self.assertIsNone(NativeRustAccelerator.native_classify_intent(""))
        self.assertIsNone(
            NativeRustAccelerator.native_classify_intent("A" * (16 * 1024 + 1))
        )

    def test_rust_compiler_signature_binding(self):
        classifier = FakeClassifier(b'{"objective":"GENERAL_RECON","confidence":0.5}')
        compiler = FakeCompiler(b'{"status":"ok"}')
        lib = FakeLibrary(classifier, compiler)
        NativeRustAccelerator._bind_signatures(lib)
        self.assertEqual(len(compiler.argtypes), 4)
        self.assertIs(compiler.restype, ctypes.c_size_t)

    def test_valid_compiled_intent_plan(self):
        payload = {
            "status": "ok",
            "schema_version": 2,
            "normalized_intent": "trace data flow",
            "objectives": ["DATA_FLOW_TRACING"],
            "static_only": True,
            "dynamic_requested": False,
            "dynamic_blocked_by_static_only": False,
            "requires_hil": False,
            "ambiguous": False,
            "alternatives_present": False,
            "requires_clarification": False,
            "target": "./samples/Example.elf",
            "target_format": "ELF",
            "target_architecture": "x86_64",
            "requested_evidence": ["TAINT_PATH", "CALL_GRAPH"],
            "resource_budget": {
                "wall_time_seconds": 45,
                "max_iterations": 20,
                "max_input_bytes": 16 * 1024 * 1024,
                "max_output_bytes": 4 * 1024 * 1024,
                "max_capability_nodes": 32,
            },
            "capability_nodes": ["rust_zero_copy_parser", "datalog_vsa_taint"],
            "unresolved": [],
            "assumptions": ["static default"],
            "execution_performed": False,
        }
        classifier = FakeClassifier(b'{"objective":"GENERAL_RECON","confidence":0.5}')
        compiler = FakeCompiler(json.dumps(payload).encode())
        NativeRustAccelerator._lib = FakeLibrary(classifier, compiler)
        NativeRustAccelerator._current_backend = BackendExecutionMode.RUST_NATIVE
        result = NativeRustAccelerator.native_compile_intent("Trace data flow")
        self.assertEqual(result["objectives"], ["DATA_FLOW_TRACING"])
        self.assertEqual(result["target"], "./samples/Example.elf")
        self.assertEqual(result["requested_evidence"], ["TAINT_PATH", "CALL_GRAPH"])
        self.assertEqual(result["resource_budget"]["wall_time_seconds"], 45)
        self.assertFalse(result["execution_performed"])

    def test_compiled_plan_rejects_unsafe_typed_slots(self):
        base = {
            "status": "ok",
            "schema_version": 2,
            "normalized_intent": "inspect target",
            "objectives": ["GENERAL_RECON"],
            "static_only": True,
            "dynamic_requested": False,
            "dynamic_blocked_by_static_only": False,
            "requires_hil": False,
            "ambiguous": False,
            "alternatives_present": False,
            "requires_clarification": False,
            "target": "./sample.bin",
            "target_format": "ELF",
            "target_architecture": "x86_64",
            "requested_evidence": ["IMPORTS"],
            "resource_budget": {
                "wall_time_seconds": 60,
                "max_iterations": 25,
                "max_input_bytes": 16 * 1024 * 1024,
                "max_output_bytes": 4 * 1024 * 1024,
                "max_capability_nodes": 32,
            },
            "capability_nodes": [],
            "unresolved": [],
            "assumptions": [],
            "execution_performed": False,
        }
        mutations = (
            {"target": "./sample.bin\n"},
            {"target_format": "UNKNOWN"},
            {"target_architecture": "UNSUPPORTED"},
            {"requested_evidence": ["EXECUTE_SHELL"]},
            {"resource_budget": {**base["resource_budget"], "max_iterations": 1000}},
        )
        for mutation in mutations:
            with self.subTest(mutation=mutation):
                candidate = {**base, **mutation}
                self.assertIsNone(
                    NativeRustAccelerator._validate_compiled_intent_payload(json.dumps(candidate))
                )

    def test_compiled_plan_rejects_execution_claim(self):
        payload = {
            "status": "ok",
            "schema_version": 2,
            "normalized_intent": "test",
            "objectives": ["GENERAL_RECON"],
            "static_only": True,
            "dynamic_requested": False,
            "dynamic_blocked_by_static_only": False,
            "requires_hil": False,
            "ambiguous": False,
            "alternatives_present": False,
            "requires_clarification": False,
            "target": None,
            "target_format": None,
            "target_architecture": None,
            "requested_evidence": [],
            "resource_budget": {
                "wall_time_seconds": 60,
                "max_iterations": 25,
                "max_input_bytes": 16 * 1024 * 1024,
                "max_output_bytes": 4 * 1024 * 1024,
                "max_capability_nodes": 32,
            },
            "capability_nodes": [],
            "unresolved": [],
            "assumptions": [],
            "execution_performed": True,
        }
        self.assertIsNone(
            NativeRustAccelerator._validate_compiled_intent_payload(json.dumps(payload))
        )

    def test_compiled_plan_rejected_for_non_rust_backend(self):
        classifier = FakeClassifier(b'{"objective":"GENERAL_RECON","confidence":0.5}')
        compiler = FakeCompiler(b'{"status":"ok"}')
        NativeRustAccelerator._lib = FakeLibrary(classifier, compiler)
        NativeRustAccelerator._current_backend = BackendExecutionMode.C_FALLBACK
        self.assertIsNone(NativeRustAccelerator.native_compile_intent("inspect binary"))

    def test_missing_classifier_symbol_is_unavailable(self):
        class LibraryWithoutClassifier:
            pass

        NativeRustAccelerator._lib = LibraryWithoutClassifier()
        NativeRustAccelerator._current_backend = BackendExecutionMode.RUST_NATIVE
        self.assertFalse(NativeRustAccelerator.has_native_intent_classifier())
        self.assertIsNone(NativeRustAccelerator.native_classify_intent("inspect binary"))


if __name__ == "__main__":
    unittest.main()

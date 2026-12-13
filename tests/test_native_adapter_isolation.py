import os
import time
import unittest
from unittest import mock

from reverse_forge.native_rust_bridge import (
    BackendExecutionMode,
    NativeRustAccelerator,
    _native_worker_dispatch,
)
from reverse_forge.capability_worker import (
    WorkerExecutionError, WorkerLimits, WorkerTimedOut, run_isolated_callable,
)


def _native_worker_crash():
    os._exit(71)


def _native_worker_sleep():
    time.sleep(2)
    return {"completed": True}


class TestNativeAdapterIsolation(unittest.TestCase):
    def setUp(self):
        self.saved = (
            NativeRustAccelerator._native_isolation_quarantined,
            NativeRustAccelerator._last_native_worker_backend
            if hasattr(NativeRustAccelerator, "_last_native_worker_backend") else None,
            NativeRustAccelerator._last_build_diagnostics[:],
        )
        NativeRustAccelerator._native_isolation_quarantined = False
        NativeRustAccelerator._last_build_diagnostics = []

    def tearDown(self):
        NativeRustAccelerator._native_isolation_quarantined = self.saved[0]
        if self.saved[1] is not None:
            NativeRustAccelerator._last_native_worker_backend = self.saved[1]
        NativeRustAccelerator._last_build_diagnostics = self.saved[2]

    def test_real_native_dispatch_runs_in_a_contained_worker(self):
        result, metrics = run_isolated_callable(
            _native_worker_dispatch,
            "backend",
            (),
            BackendExecutionMode.PURE_PYTHON.value,
            limits=WorkerLimits(
                cpu_seconds=10,
                wall_seconds=15.0,
                memory_bytes=512 * 1024 * 1024,
                input_bytes=1024 * 1024,
                output_bytes=64 * 1024,
                file_bytes=1024 * 1024,
                max_processes=8,
            ),
        )
        self.assertEqual(
            result,
            {"available": False, "backend": BackendExecutionMode.PURE_PYTHON.value},
        )
        self.assertEqual(metrics["worker_status"], "completed")

    def test_abnormal_native_worker_exit_is_reported_as_typed_failure(self):
        with self.assertRaisesRegex(WorkerExecutionError, "worker_exited_without_result"):
            run_isolated_callable(
                _native_worker_crash,
                limits=WorkerLimits(wall_seconds=5.0, memory_bytes=512 * 1024 * 1024),
            )

    def test_native_worker_timeout_is_enforced(self):
        with self.assertRaises(WorkerTimedOut):
            run_isolated_callable(
                _native_worker_sleep,
                limits=WorkerLimits(wall_seconds=0.2, cpu_seconds=5, memory_bytes=512 * 1024 * 1024),
            )

    @mock.patch("reverse_forge.capability_worker.run_isolated_callable")
    def test_scalar_native_result_comes_from_worker(self, run_worker):
        run_worker.return_value = (
            {
                "available": True,
                "backend": BackendExecutionMode.RUST_NATIVE.value,
                "value": 3.25,
            },
            {"worker_status": "completed"},
        )
        result = NativeRustAccelerator.native_entropy(b"sample")
        self.assertEqual(result, 3.25)
        run_worker.assert_called_once()
        self.assertEqual(
            NativeRustAccelerator._last_native_worker_backend,
            BackendExecutionMode.RUST_NATIVE.value,
        )

    @mock.patch("reverse_forge.capability_worker.run_isolated_callable")
    def test_worker_failure_quarantines_native_and_uses_python_fallback(self, run_worker):
        from reverse_forge.capability_worker import WorkerExecutionError
        run_worker.side_effect = WorkerExecutionError("worker_exited_without_result")
        from reverse_forge.pe_analyzer import PEAnalyzer
        with mock.patch.object(PEAnalyzer, "calculate_entropy", return_value=0.0):
            result = NativeRustAccelerator.native_entropy(b"sample")
        self.assertEqual(result, 0.0)
        self.assertTrue(NativeRustAccelerator._native_isolation_quarantined)
        self.assertTrue(any("quarantined" in x for x in NativeRustAccelerator.get_build_diagnostics()))
        run_worker.reset_mock()
        with mock.patch.object(PEAnalyzer, "calculate_entropy", return_value=0.0):
            NativeRustAccelerator.native_entropy(b"non-empty")
        run_worker.assert_not_called()

    @mock.patch("reverse_forge.capability_worker.run_isolated_callable")
    def test_out_of_range_native_result_is_not_published(self, run_worker):
        run_worker.return_value = (
            {
                "available": True,
                "backend": BackendExecutionMode.RUST_NATIVE.value,
                "value": 9.0,
            },
            {"worker_status": "completed"},
        )
        from reverse_forge.pe_analyzer import PEAnalyzer
        with mock.patch.object(PEAnalyzer, "calculate_entropy", return_value=1.5):
            self.assertEqual(NativeRustAccelerator.native_entropy(b"sample"), 1.5)
        self.assertTrue(NativeRustAccelerator._native_isolation_quarantined)

    @mock.patch.object(NativeRustAccelerator, "ensure_compiled", return_value=None)
    def test_worker_dispatch_reports_unavailable_without_native_asset(self, _ensure):
        result = NativeRustAccelerator._execute_native_operation("entropy", (b"abc",))
        self.assertEqual(result["available"], False)
        self.assertEqual(result["backend"], BackendExecutionMode.PURE_PYTHON.value)

    def test_unknown_operation_is_rejected(self):
        with mock.patch.object(NativeRustAccelerator, "ensure_compiled", return_value=object()):
            with self.assertRaisesRegex(ValueError, "native_operation_unknown"):
                NativeRustAccelerator._execute_native_operation("unknown", ())


if __name__ == "__main__":
    unittest.main()

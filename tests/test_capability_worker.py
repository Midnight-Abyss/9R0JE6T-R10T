import multiprocessing
import os
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path

from reverse_forge.capability_worker import (
    WorkerLimits, WorkerResourceExceeded, WorkerTimedOut, run_isolated_callable,
)
from reverse_forge.analysis_orchestrator import AnalysisCommandRegistry


def _return_value():
    return {"ok": True, "count": 3}


def _large_value():
    return {"payload": "x" * 4096}


def _echo_length(value):
    return {"length": len(value)}


def _sleep():
    time.sleep(1)
    return {"late": True}


def _spawn_descendant():
    child = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(30)"])
    return {"child_pid": child.pid}


def _write_marker(path):
    Path(path).write_text("runner_released")
    return {"written": True}


def _long_worker(pid_path):
    Path(pid_path).write_text(str(os.getpid()))
    time.sleep(30)
    return {"finished": True}


def _supervise_long_worker(pid_path):
    run_isolated_callable(
        _long_worker, pid_path,
        limits=WorkerLimits(cpu_seconds=60, wall_seconds=60),
    )


class _AttachFailureContainment:
    mode = "test_attach_failure"

    def attach(self, pid):
        raise OSError("simulated_attach_denied")

    def terminate(self):
        pass

    def snapshot(self):
        return {}

    def close(self):
        return None


def _mutate_parent_copy(values):
    values.append("child")
    return {"length": len(values)}


def _oversized_state_facts(state):
    return {"must_not_publish": "x" * 2048}


def _incomplete_state_facts(state):
    return {"undeclared_partial": True}


class TestCapabilityWorker(unittest.TestCase):
    def test_worker_limits_reject_non_finite_or_invalid_wall_deadlines(self):
        for value in (0, -1, float("nan"), float("inf"), float("-inf"), 3601, 10**1000, True, "10"):
            with self.subTest(wall_seconds=value):
                with self.assertRaisesRegex(ValueError, "worker_limit_invalid:wall_seconds"):
                    WorkerLimits(wall_seconds=value)

    def test_worker_limits_accept_finite_positive_wall_deadline(self):
        limits = WorkerLimits(wall_seconds=0.25)
        self.assertEqual(limits.wall_seconds, 0.25)

    def test_worker_returns_validated_json_and_metrics(self):
        value, metrics = run_isolated_callable(_return_value)
        self.assertEqual(value, {"ok": True, "count": 3})
        self.assertIn("worker_exit_code", metrics)
        self.assertEqual(metrics["worker_exit_code"], 0)
        self.assertEqual(metrics["worker_start_method"], "spawn")
        self.assertGreater(metrics["worker_pid"], 0)
        self.assertIn("worker_peak_rss_bytes", metrics)
        self.assertIn("worker_peak_rss_source", metrics)
        if metrics["worker_peak_rss_bytes"] is not None:
            self.assertGreater(metrics["worker_peak_rss_bytes"], 0)
            self.assertIn(metrics["worker_peak_rss_source"], {
                "getrusage_ru_maxrss_kib", "getrusage_ru_maxrss_bytes",
            })
        else:
            self.assertIn(metrics["worker_peak_rss_source"], {
                "unavailable", "unsupported_platform_units",
            })
        self.assertIn(metrics["containment_mode"], {
            "cgroup_v2_memory_pids", "cgroup_v2_memory_only", "rlimit_as_only",
            "windows_job_object",
        })
        self.assertEqual(metrics["worker_status"], "completed")
        self.assertEqual(metrics["worker_memory_limit_bytes"], 1024 * 1024 * 1024)
        self.assertIn(metrics["worker_memory_enforcement"], {
            "cgroup_v2_hard_limit", "windows_job_object_hard_limit",
            "rlimit_as_virtual_address_space_only",
        })

    def test_worker_input_limit_is_enforced_before_spawn(self):
        with self.assertRaises(WorkerResourceExceeded):
            run_isolated_callable(
                _echo_length,
                "x" * 4096,
                limits=WorkerLimits(input_bytes=128),
            )

    def test_worker_output_limit_is_enforced_before_publication_with_metrics(self):
        with self.assertRaises(WorkerResourceExceeded) as caught:
            run_isolated_callable(
                _large_value,
                limits=WorkerLimits(output_bytes=128),
            )
        metrics = caught.exception.resource_metrics
        self.assertEqual(metrics["worker_status"], "resource_exceeded")
        self.assertEqual(metrics["worker_failure_reason"], "worker_output_limit")
        self.assertGreater(metrics["worker_output_bytes"], 128)
        self.assertIsNotNone(metrics["worker_peak_rss_bytes"])

    def test_worker_wall_timeout_terminates_child_and_retains_failure_metrics(self):
        with self.assertRaises(WorkerTimedOut) as caught:
            run_isolated_callable(
                _sleep,
                limits=WorkerLimits(cpu_seconds=2, wall_seconds=0.1),
            )
        metrics = caught.exception.resource_metrics
        self.assertIsInstance(metrics, dict)
        self.assertEqual(metrics["worker_status"], "timed_out")
        self.assertEqual(metrics["worker_memory_limit_bytes"], 1024 * 1024 * 1024)
        self.assertIn(metrics["worker_memory_enforcement"], {
            "cgroup_v2_hard_limit", "windows_job_object_hard_limit",
            "rlimit_as_virtual_address_space_only",
        })
        self.assertGreaterEqual(metrics["worker_wall_seconds"], 0.1)
        self.assertIsNotNone(metrics["worker_exit_code"])

    def test_worker_rejects_non_serializable_callable_without_fork_fallback(self):
        from reverse_forge.capability_worker import WorkerExecutionError
        with self.assertRaisesRegex(WorkerExecutionError, "worker_spawn_input_not_serializable"):
            run_isolated_callable(lambda: {"not": "picklable"})

    def test_worker_cancellation_terminates_spawned_child(self):
        from reverse_forge.capability_worker import WorkerCancelled
        started = time.monotonic()
        with self.assertRaises(WorkerCancelled) as caught:
            run_isolated_callable(
                _sleep,
                limits=WorkerLimits(cpu_seconds=2, wall_seconds=3),
                cancel_check=lambda: time.monotonic() - started > 0.15,
            )
        self.assertEqual(caught.exception.resource_metrics["worker_status"], "cancelled")
        self.assertIsNotNone(caught.exception.resource_metrics["worker_exit_code"])

    @unittest.skipUnless(os.name == "nt", "Windows Job Object qualification")
    def test_windows_job_close_terminates_descendant_processes(self):
        import ctypes
        from ctypes import wintypes
        result, metrics = run_isolated_callable(_spawn_descendant)
        self.assertEqual(metrics["containment_mode"], "windows_job_object")
        child_pid = result["child_pid"]
        kernel = ctypes.WinDLL("kernel32", use_last_error=True)
        kernel.OpenProcess.restype = wintypes.HANDLE
        kernel.CloseHandle.argtypes = [wintypes.HANDLE]
        alive = True
        for _ in range(60):
            handle = kernel.OpenProcess(0x1000, False, child_pid)
            if not handle:
                alive = False
                break
            kernel.CloseHandle(handle)
            time.sleep(0.05)
        self.assertFalse(alive, "Job Object close left a descendant process alive")

    @unittest.skipUnless(os.name == "nt", "Windows Job Object qualification")
    def test_windows_parent_crash_closes_worker_job(self):
        import ctypes
        from ctypes import wintypes
        with tempfile.TemporaryDirectory() as temp:
            pid_file = Path(temp) / "worker.pid"
            ctx = multiprocessing.get_context("spawn")
            supervisor = ctx.Process(target=_supervise_long_worker, args=(str(pid_file),))
            supervisor.start()
            deadline = time.monotonic() + 10
            while time.monotonic() < deadline and supervisor.is_alive() and not pid_file.exists():
                time.sleep(0.05)
            self.assertTrue(pid_file.exists(), "worker did not start before supervisor deadline")
            worker_pid = int(pid_file.read_text())
            supervisor.kill()
            supervisor.join(timeout=3)
            kernel = ctypes.WinDLL("kernel32", use_last_error=True)
            kernel.OpenProcess.restype = wintypes.HANDLE
            kernel.CloseHandle.argtypes = [wintypes.HANDLE]
            alive = True
            for _ in range(60):
                handle = kernel.OpenProcess(0x1000, False, worker_pid)
                if not handle:
                    alive = False
                    break
                kernel.CloseHandle(handle)
                time.sleep(0.05)
            self.assertFalse(alive, "supervisor crash left its worker process alive")

    def test_parent_crash_does_not_leave_worker_running(self):
        if os.name != "posix":
            self.skipTest("parent-death procfs assertion is POSIX-specific")
        with tempfile.TemporaryDirectory() as temp:
            pid_file = Path(temp) / "worker.pid"
            ctx = multiprocessing.get_context("spawn")
            supervisor = ctx.Process(target=_supervise_long_worker, args=(str(pid_file),))
            supervisor.start()
            deadline = time.monotonic() + 10
            while time.monotonic() < deadline and supervisor.is_alive() and not pid_file.exists():
                time.sleep(0.05)
            self.assertTrue(pid_file.exists(), "worker did not start before supervisor deadline")
            worker_pid = int(pid_file.read_text())
            supervisor.kill()
            supervisor.join(timeout=3)
            for _ in range(60):
                stat_path = Path(f"/proc/{worker_pid}/stat")
                if not stat_path.exists():
                    break
                try:
                    if stat_path.read_text().split()[2] == "Z":
                        break
                except (OSError, IndexError):
                    break
                time.sleep(0.05)
            stat_path = Path(f"/proc/{worker_pid}/stat")
            if stat_path.exists():
                try:
                    self.assertEqual(stat_path.read_text().split()[2], "Z")
                except (OSError, IndexError):
                    pass

    def test_worker_is_never_released_when_containment_attach_fails(self):
        from unittest.mock import patch
        from reverse_forge.capability_worker import WorkerExecutionError
        with tempfile.TemporaryDirectory() as temp:
            marker = Path(temp) / "runner-started"
            with patch(
                "reverse_forge.capability_worker.create_platform_containment",
                return_value=_AttachFailureContainment(),
            ):
                with self.assertRaisesRegex(WorkerExecutionError, "worker_containment_attach_failed") as caught:
                    run_isolated_callable(_write_marker, str(marker))
            self.assertFalse(marker.exists())
            self.assertEqual(caught.exception.resource_metrics["worker_status"], "failed")
            self.assertEqual(
                caught.exception.resource_metrics["worker_failure_reason"],
                "worker_containment_attach_failed",
            )

    def test_worker_cleanup_terminates_descendant_processes(self):
        if os.name != "posix":
            self.skipTest("procfs descendant-state assertion is POSIX-specific")
        result, _ = run_isolated_callable(_spawn_descendant)
        child_pid = result["child_pid"]
        for _ in range(40):
            stat_path = Path(f"/proc/{child_pid}/stat")
            if not stat_path.exists():
                break
            try:
                state = stat_path.read_text().split()[2]
            except (OSError, IndexError):
                break
            if state == "Z":
                break
            time.sleep(0.05)
        stat_path = Path(f"/proc/{child_pid}/stat")
        if stat_path.exists():
            try:
                self.assertEqual(stat_path.read_text().split()[2], "Z")
            except (OSError, IndexError):
                pass

    def test_worker_mutations_are_not_published_to_parent_memory(self):
        values = ["parent"]
        result, _ = run_isolated_callable(_mutate_parent_copy, values)
        self.assertEqual(result, {"length": 2})
        self.assertEqual(values, ["parent"])

    def test_builtin_registry_capabilities_opt_into_isolation(self):
        registry = AnalysisCommandRegistry()
        self.assertTrue(registry.get("identify_binary").isolated)

    def test_isolated_capability_discards_oversized_facts_atomically(self):
        import os
        import tempfile
        from reverse_forge.analysis_orchestrator import AnalysisCommand, AnalysisCommandRegistry, AnalysisOrchestrator
        if os.name != "posix":
            self.skipTest("POSIX worker unavailable")
        with tempfile.NamedTemporaryFile(delete=False) as target:
            target.write(b"isolated-output-limit")
            target_path = target.name
        try:
            registry = AnalysisCommandRegistry()
            registry._commands = {
                "oversized_isolated": AnalysisCommand(
                    "oversized_isolated", "oversized isolated result",
                    produces={"must_not_publish"},
                    runner=_oversized_state_facts,
                    isolated=True,
                )
            }
            state = AnalysisOrchestrator(target_path, registry=registry).run(
                max_command_output_bytes=128
            )
            self.assertEqual(state.results[-1].status, "BUDGET_EXHAUSTED")
            self.assertNotIn("must_not_publish", state.facts)
            self.assertEqual(state.results[-1].facts, {})
            worker_metrics = state.results[-1].resource_metrics["worker"]
            self.assertEqual(worker_metrics["worker_status"], "resource_exceeded")
            self.assertEqual(worker_metrics["worker_memory_limit_bytes"], 1024 * 1024 * 1024)
        finally:
            os.unlink(target_path)

    def test_missing_declared_fact_does_not_publish_partial_worker_facts(self):
        import os
        import tempfile
        from reverse_forge.analysis_orchestrator import AnalysisCommand, AnalysisCommandRegistry, AnalysisOrchestrator
        if os.name != "posix":
            self.skipTest("POSIX spawn worker unavailable")
        with tempfile.NamedTemporaryFile(delete=False) as target:
            target.write(b"atomic-fact-publication")
            target_path = target.name
        try:
            registry = AnalysisCommandRegistry()
            registry._commands = {
                "incomplete_isolated": AnalysisCommand(
                    "incomplete_isolated", "incomplete isolated result",
                    produces={"required_fact"},
                    runner=_incomplete_state_facts,
                    isolated=True,
                )
            }
            state = AnalysisOrchestrator(target_path, registry=registry).run(max_steps=1)
            self.assertNotIn("undeclared_partial", state.facts)
            self.assertNotIn("required_fact", state.facts)
            self.assertNotEqual(state.results[-1].status, "COMPLETED")
        finally:
            os.unlink(target_path)

    def test_builtin_analysis_publishes_complete_worker_result(self):
        import os
        from reverse_forge.analysis_orchestrator import AnalysisOrchestrator
        fixture = os.path.join(os.path.dirname(__file__), "fixtures", "known_control_flow_unstripped.elf")
        if os.name != "posix" or not os.path.exists(fixture):
            self.skipTest("POSIX worker fixture unavailable")
        state = AnalysisOrchestrator(fixture, registry=AnalysisCommandRegistry()).run(max_steps=1)
        self.assertEqual(state.results[0].status, "COMPLETED")
        self.assertIn("metadata", state.facts)
        self.assertIn("worker", state.results[0].resource_metrics)
        self.assertEqual(state.results[0].resource_metrics["worker"]["worker_start_method"], "spawn")
        self.assertNotEqual(state.format, "Unknown")
        self.assertNotEqual(state.architecture, "Unknown")


if __name__ == "__main__":
    unittest.main()

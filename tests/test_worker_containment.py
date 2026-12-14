import os
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path
from unittest.mock import patch

from reverse_forge.worker_containment import CgroupV2Lease, ContainmentUnavailable, WindowsJobObject, create_platform_containment
from reverse_forge.capability_worker import WorkerLimits, WorkerResourceExceeded, run_isolated_callable


def _write_temp_until_growth_limit():
    import tempfile
    target = Path(tempfile.gettempdir()) / "morrow-growth-qualification.bin"
    with target.open("wb") as handle:
        for _ in range(512):
            handle.write(b"M" * (64 * 1024))
            handle.flush()
            time.sleep(0.002)
    return {"written": target.stat().st_size}


def _spawn_cpu_burners():
    code = "import time\nend = time.process_time() + 0.8\nwhile time.process_time() < end: pass"
    children = [
        subprocess.Popen(
            [sys.executable, "-c", code],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        for _ in range(4)
    ]
    return [child.wait(timeout=5) for child in children]


def _spawn_past_process_limit():
    children = []
    try:
        for _ in range(16):
            children.append(subprocess.Popen(
                [sys.executable, "-c", "import time; time.sleep(3)"],
                stdin=subprocess.DEVNULL,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            ))
        time.sleep(0.2)
        return len(children)
    finally:
        for child in children:
            if child.poll() is None:
                child.terminate()
        for child in children:
            try:
                child.wait(timeout=2)
            except subprocess.TimeoutExpired:
                child.kill()
                child.wait(timeout=2)


def _allocate_past_cgroup_limit():
    data = bytearray(256 * 1024 * 1024)
    for offset in range(0, len(data), 4096):
        data[offset] = 1
    return {"allocated": len(data)}


class TestCgroupV2Lease(unittest.TestCase):
    def test_create_attach_and_collect_metrics_without_parent_mutation(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            (root / 'cgroup.controllers').write_text('memory pids\n')
            (root / 'cgroup.subtree_control').write_text('memory pids\n')
            original_mkdir = Path.mkdir
            def fake_mkdir(path, *args, **kwargs):
                original_mkdir(path, *args, **kwargs)
                for name, value in {
                    'memory.max': '', 'memory.oom.group': '', 'memory.swap.max': '',
                    'pids.max': '', 'cgroup.procs': '', 'cgroup.kill': '',
                    'cgroup.events': 'populated 0\n', 'memory.peak': '123456\n',
                    'pids.peak': '4\n', 'memory.events': 'oom_kill 1\n',
                    'pids.events': 'max 0\n',
                }.items():
                    (path / name).write_text(value)
            before = (root / 'cgroup.subtree_control').read_text()
            with patch.object(Path, 'mkdir', fake_mkdir):
                lease = CgroupV2Lease.create_at(root, 96 * 1024 * 1024, 12)
            self.assertEqual((lease.path / 'memory.max').read_text(), str(96 * 1024 * 1024))
            self.assertEqual((lease.path / 'memory.oom.group').read_text(), '1')
            self.assertEqual((lease.path / 'memory.swap.max').read_text(), '0')
            self.assertEqual((lease.path / 'pids.max').read_text(), '12')
            lease.attach(43210)
            self.assertEqual((lease.path / 'cgroup.procs').read_text(), '43210')
            metrics = lease.snapshot()
            self.assertEqual(metrics['cgroup_memory_peak_bytes'], 123456)
            self.assertEqual(metrics['cgroup_pids_peak'], 4)
            self.assertEqual(metrics['cgroup_memory_event_oom_kill'], 1)
            self.assertEqual((root / 'cgroup.subtree_control').read_text(), before)

    def test_missing_memory_delegation_fails_closed(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            (root / 'cgroup.subtree_control').write_text('pids\n')
            with self.assertRaisesRegex(ContainmentUnavailable, 'memory_controller_not_delegated'):
                CgroupV2Lease.create_at(root, 64 * 1024 * 1024, 8)
            self.assertEqual(list(root.iterdir()), [root / 'cgroup.subtree_control'])

    def test_cgroup_memory_ceiling_is_enforced_by_kernel(self):
        if os.name != "posix" or os.geteuid() != 0:
            self.skipTest("requires root access to a delegated cgroup v2 hierarchy")
        probe = CgroupV2Lease.discover(128 * 1024 * 1024, 8)
        if probe is None:
            self.skipTest("cgroup v2 memory controller is not writable")
        cleanup_error = probe.close()
        if cleanup_error:
            self.skipTest("cgroup v2 probe could not be cleaned up")
        with self.assertRaisesRegex(WorkerResourceExceeded, "worker_cgroup_memory_limit_exceeded") as caught:
            run_isolated_callable(
                _allocate_past_cgroup_limit,
                limits=WorkerLimits(
                    memory_bytes=128 * 1024 * 1024,
                    cpu_seconds=10,
                    wall_seconds=20,
                    require_hard_memory=True,
                ),
            )
        metrics = caught.exception.resource_metrics
        self.assertEqual(metrics["worker_memory_enforcement"], "cgroup_v2_hard_limit")
        self.assertGreater(metrics.get("cgroup_memory_event_oom_kill", 0), 0)

    def test_cgroup_process_ceiling_is_enforced_by_kernel(self):
        if os.name != "posix" or os.geteuid() != 0:
            self.skipTest("requires root access to a delegated cgroup v2 hierarchy")
        probe = CgroupV2Lease.discover(256 * 1024 * 1024, 3)
        if probe is None:
            self.skipTest("cgroup v2 pids controller is not writable")
        cleanup_error = probe.close()
        if cleanup_error:
            self.skipTest("cgroup v2 probe could not be cleaned up")
        with self.assertRaisesRegex(WorkerResourceExceeded, "worker_process_limit_exceeded") as caught:
            run_isolated_callable(
                _spawn_past_process_limit,
                limits=WorkerLimits(
                    memory_bytes=256 * 1024 * 1024,
                    cpu_seconds=10,
                    wall_seconds=10,
                    max_processes=3,
                    require_hard_memory=True,
                ),
            )
        metrics = caught.exception.resource_metrics
        self.assertEqual(metrics["containment_mode"], "cgroup_v2_memory_pids")
        self.assertGreater(metrics.get("cgroup_pids_event_max", 0), 0)

    def test_cgroup_cpu_budget_covers_entire_worker_process_tree(self):
        if os.name != "posix" or os.geteuid() != 0:
            self.skipTest("requires root access to a delegated cgroup v2 hierarchy")
        probe = CgroupV2Lease.discover(512 * 1024 * 1024, 8)
        if probe is None:
            self.skipTest("cgroup v2 memory controller is not writable")
        cleanup_error = probe.close()
        if cleanup_error:
            self.skipTest("cgroup v2 probe could not be cleaned up")
        with self.assertRaisesRegex(WorkerResourceExceeded, "worker_cpu_time_limit_exceeded") as caught:
            run_isolated_callable(
                _spawn_cpu_burners,
                limits=WorkerLimits(
                    memory_bytes=512 * 1024 * 1024,
                    cpu_seconds=1,
                    wall_seconds=10,
                    max_processes=8,
                    require_hard_memory=True,
                ),
            )
        metrics = caught.exception.resource_metrics
        self.assertEqual(metrics["worker_cpu_enforcement"], "cgroup_v2_aggregate_usage_monitor")
        self.assertGreater(metrics["worker_cpu_seconds"], 1.0)

    @unittest.skipUnless(sys.platform.startswith("linux"), "Linux cgroup v2 discovery contract")
    def test_explicit_root_requires_memory_controller(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            (root / "cgroup.subtree_control").write_text("pids\n")
            with patch.dict(os.environ, {"MORROW_WORKER_CGROUP_ROOT": str(root)}):
                with patch("reverse_forge.worker_containment._cgroup2_mountpoint", return_value=root):
                    with self.assertRaisesRegex(ContainmentUnavailable, "memory_controller_not_delegated"):
                        CgroupV2Lease.discover(64 * 1024 * 1024, 8)

    @unittest.skipUnless(sys.platform.startswith("linux"), "Linux cgroup v2 discovery contract")
    def test_explicit_root_outside_cgroup_mount_is_rejected(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            (root / "cgroup.subtree_control").write_text("memory pids\n")
            with patch.dict(os.environ, {"MORROW_WORKER_CGROUP_ROOT": str(root)}):
                with patch("reverse_forge.worker_containment._cgroup2_mountpoint", return_value=Path("/proc")):
                    with self.assertRaisesRegex(ContainmentUnavailable, "configured_root_not_on_cgroup2_mount"):
                        CgroupV2Lease.discover(64 * 1024 * 1024, 8)

    @unittest.skipUnless(sys.platform.startswith("linux"), "Linux cgroup v2 discovery contract")
    def test_required_cgroup_mode_fails_closed_when_unavailable(self):
        with patch.dict(os.environ, {"MORROW_REQUIRE_CGROUP_V2": "1"}):
            with patch("reverse_forge.worker_containment.CgroupV2Lease.discover", return_value=None):
                with self.assertRaisesRegex(ContainmentUnavailable, "cgroup_v2_memory_controller_unavailable"):
                    create_platform_containment(WorkerLimits())

    def test_windows_adapter_is_not_claimed_on_other_platforms(self):
        if os.name == 'nt':
            self.skipTest('Windows-only adapter')
        with self.assertRaisesRegex(ContainmentUnavailable, 'windows_job_objects_unavailable'):
            WindowsJobObject(64 * 1024 * 1024, 2, 8)


@unittest.skipUnless(os.name == "nt", "Windows Job Object host qualification")
class TestWindowsJobObjectHost(unittest.TestCase):
    @staticmethod
    def _sleeping_child():
        return subprocess.Popen(
            [sys.executable, "-c", "import time; time.sleep(30)"],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )

    def test_job_limits_are_applied_and_attached_process_is_terminated(self):
        memory_limit = 256 * 1024 * 1024
        process_limit = 2
        job = WindowsJobObject(memory_limit, 30, process_limit)
        child = self._sleeping_child()
        try:
            job.attach(child.pid)
            metrics = job.snapshot()
            self.assertEqual(metrics["job_process_memory_limit_bytes"], memory_limit)
            self.assertEqual(metrics["job_memory_limit_bytes"], memory_limit)
            self.assertEqual(metrics["job_active_process_limit"], process_limit)
            flags = metrics["job_limit_flags"]
            for required_flag in (0x0002, 0x0004, 0x0008, 0x0100, 0x0200, 0x2000):
                self.assertTrue(flags & required_flag, f"missing Job Object limit flag: {required_flag:#x}")
            job.terminate()
            child.wait(timeout=10)
            self.assertNotEqual(child.returncode, 0)
        finally:
            job.terminate()
            cleanup_error = job.close()
            if child.poll() is None:
                child.kill()
                child.wait(timeout=5)
            self.assertIsNone(cleanup_error)

    def test_worker_temp_file_growth_is_detected_and_worker_is_terminated(self):
        limit = 512 * 1024
        with self.assertRaises(WorkerResourceExceeded) as caught:
            run_isolated_callable(_write_temp_until_growth_limit, limits=WorkerLimits(file_bytes=limit, wall_seconds=10))
        metrics = caught.exception.resource_metrics
        self.assertEqual(metrics["worker_failure_reason"], "worker_file_growth_limit")
        self.assertEqual(metrics["worker_file_growth_enforcement"], "windows_temp_scratch_polling")
        self.assertGreater(metrics["worker_scratch_bytes_observed"], limit)
        self.assertEqual(metrics["worker_status"], "resource_exceeded")

    def test_closing_job_handle_terminates_attached_process(self):
        job = WindowsJobObject(256 * 1024 * 1024, 30, 2)
        child = self._sleeping_child()
        try:
            job.attach(child.pid)
            cleanup_error = job.close()
            self.assertIsNone(cleanup_error)
            child.wait(timeout=10)
            self.assertNotEqual(child.returncode, 0)
        finally:
            if child.poll() is None:
                child.kill()
                child.wait(timeout=5)
            job.close()

if __name__ == '__main__':
    unittest.main()

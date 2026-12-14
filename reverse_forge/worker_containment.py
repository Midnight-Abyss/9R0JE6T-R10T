"""OS-level containment adapters for isolated capability workers."""
from __future__ import annotations

import os
import sys
import time
import uuid
from pathlib import Path


class ContainmentUnavailable(RuntimeError):
    pass


def _read_words(path: Path) -> set[str]:
    try:
        return set(path.read_text(encoding="ascii").split())
    except OSError:
        return set()


def _parse_kv(path: Path) -> dict[str, int]:
    result: dict[str, int] = {}
    try:
        for line in path.read_text(encoding="ascii").splitlines():
            parts = line.split()
            if len(parts) == 2:
                try:
                    result[parts[0]] = int(parts[1])
                except ValueError:
                    pass
    except OSError:
        pass
    return result


def _cgroup2_mountpoint() -> Path | None:
    try:
        lines = Path("/proc/self/mountinfo").read_text(encoding="ascii").splitlines()
    except OSError:
        return None
    for line in lines:
        fields = line.split(" - ", 1)
        if len(fields) != 2 or not fields[1].startswith("cgroup2 "):
            continue
        left = fields[0].split()
        if len(left) >= 5:
            return Path(
                left[4].replace(r"\040", " ").replace(r"\011", "\t")
                .replace(r"\012", "\n").replace(r"\134", "\\")
            )
    return None


def _current_cgroup(mountpoint: Path) -> Path | None:
    try:
        lines = Path("/proc/self/cgroup").read_text(encoding="ascii").splitlines()
    except OSError:
        return None
    for line in lines:
        parts = line.split(":", 2)
        if len(parts) == 3 and parts[0] == "0":
            relative = parts[2].lstrip("/")
            candidate = mountpoint / relative
            return candidate if candidate.is_dir() else None
    return None


class CgroupV2Lease:
    """A private leaf cgroup; never changes a parent controller configuration."""

    mode = "cgroup_v2_memory_pids"

    def __init__(self, path: Path):
        self.path = path
        self._closed = False

    @classmethod
    def discover(cls, memory_bytes: int, max_processes: int):
        if not sys.platform.startswith("linux"):
            return None

        explicit = os.environ.get("MORROW_WORKER_CGROUP_ROOT")
        mountpoint = _cgroup2_mountpoint()
        if explicit:
            root = Path(explicit).resolve()
            if not root.is_dir():
                raise ContainmentUnavailable("configured_cgroup_root_missing")
            if mountpoint is None or not root.is_relative_to(mountpoint.resolve()):
                raise ContainmentUnavailable("configured_root_not_on_cgroup2_mount")
            return cls.create_at(root, memory_bytes, max_processes)

        if mountpoint is None:
            return None

        candidates = []
        current = _current_cgroup(mountpoint)
        if current is not None:
            candidates.append(current)
        if mountpoint not in candidates:
            candidates.append(mountpoint)

        for root in candidates:
            enabled = _read_words(root / "cgroup.subtree_control")
            if "memory" not in enabled:
                continue
            try:
                return cls.create_at(root, memory_bytes, max_processes)
            except (OSError, ContainmentUnavailable):
                continue
        return None

    @classmethod
    def create_at(cls, root: Path, memory_bytes: int, max_processes: int):
        root = Path(root)
        enabled = _read_words(root / "cgroup.subtree_control")
        if "memory" not in enabled:
            raise ContainmentUnavailable("cgroup_memory_controller_not_delegated")
        path = root / f"morrow-worker-{os.getpid()}-{uuid.uuid4().hex[:12]}"
        path.mkdir(mode=0o700)
        lease = cls(path)
        try:
            required = {
                "memory.max": str(memory_bytes),
                "memory.oom.group": "1",
            }
            for filename, value in required.items():
                target = path / filename
                if not target.exists():
                    raise ContainmentUnavailable("cgroup_control_missing:" + filename)
                target.write_text(value, encoding="ascii")
            swap_limit = path / "memory.swap.max"
            if swap_limit.exists():
                swap_limit.write_text("0", encoding="ascii")
            pids_limit = path / "pids.max"
            pids_enforced = pids_limit.exists() and "pids" in enabled
            if pids_enforced:
                pids_limit.write_text(str(max_processes), encoding="ascii")
            lease.mode = "cgroup_v2_memory_pids" if pids_enforced else "cgroup_v2_memory_only"
            if not (path / "cgroup.procs").exists():
                raise ContainmentUnavailable("cgroup_process_control_missing")
            return lease
        except Exception:
            try:
                path.rmdir()
            except OSError:
                pass
            raise

    def attach(self, pid: int) -> None:
        if self._closed:
            raise ContainmentUnavailable("cgroup_lease_closed")
        (self.path / "cgroup.procs").write_text(str(int(pid)), encoding="ascii")

    def terminate(self) -> None:
        if self._closed:
            return
        kill_file = self.path / "cgroup.kill"
        if kill_file.exists():
            try:
                kill_file.write_text("1", encoding="ascii")
                return
            except OSError:
                pass
        try:
            pids = (self.path / "cgroup.procs").read_text(encoding="ascii").split()
        except OSError:
            pids = []
        for value in pids:
            try:
                os.kill(int(value), 9)
            except (ProcessLookupError, ValueError, PermissionError):
                pass

    def snapshot(self) -> dict[str, int]:
        result: dict[str, int] = {}
        for filename, key in (
            ("memory.peak", "cgroup_memory_peak_bytes"),
            ("pids.peak", "cgroup_pids_peak"),
        ):
            try:
                value = (self.path / filename).read_text(encoding="ascii").strip()
                if value.isdigit():
                    result[key] = int(value)
            except OSError:
                pass
        for filename, prefix in (
            ("memory.events", "cgroup_memory_event_"),
            ("pids.events", "cgroup_pids_event_"),
        ):
            result.update({prefix + key: value for key, value in _parse_kv(self.path / filename).items()})
        cpu = _parse_kv(self.path / "cpu.stat")
        if "usage_usec" in cpu:
            result["cgroup_cpu_usage_usec"] = cpu["usage_usec"]
        return result

    def cpu_usage_usec(self) -> int | None:
        value = _parse_kv(self.path / "cpu.stat").get("usage_usec")
        return value if isinstance(value, int) and value >= 0 else None

    def close(self) -> str | None:
        if self._closed:
            return None
        self.terminate()
        events = self.path / "cgroup.events"
        deadline = time.monotonic() + 1.0
        while time.monotonic() < deadline:
            values = _parse_kv(events)
            if values.get("populated", 0) == 0:
                break
            time.sleep(0.02)
        try:
            self.path.rmdir()
            self._closed = True
            return None
        except OSError as exc:
            return f"cgroup_cleanup_failed:{type(exc).__name__}:{exc}"


class WindowsJobObject:
    """Windows Job Object with memory, CPU-time and kill-on-close limits."""

    mode = "windows_job_object"

    def __init__(self, memory_bytes: int, cpu_seconds: int, max_processes: int):
        if os.name != "nt":
            raise ContainmentUnavailable("windows_job_objects_unavailable")
        import ctypes
        from ctypes import wintypes

        class BasicLimitInformation(ctypes.Structure):
            _fields_ = [
                ("PerProcessUserTimeLimit", ctypes.c_longlong),
                ("PerJobUserTimeLimit", ctypes.c_longlong),
                ("LimitFlags", wintypes.DWORD),
                ("MinimumWorkingSetSize", ctypes.c_size_t),
                ("MaximumWorkingSetSize", ctypes.c_size_t),
                ("ActiveProcessLimit", wintypes.DWORD),
                ("Affinity", ctypes.c_size_t),
                ("PriorityClass", wintypes.DWORD),
                ("SchedulingClass", wintypes.DWORD),
            ]

        class IoCounters(ctypes.Structure):
            _fields_ = [
                ("ReadOperationCount", ctypes.c_ulonglong),
                ("WriteOperationCount", ctypes.c_ulonglong),
                ("OtherOperationCount", ctypes.c_ulonglong),
                ("ReadTransferCount", ctypes.c_ulonglong),
                ("WriteTransferCount", ctypes.c_ulonglong),
                ("OtherTransferCount", ctypes.c_ulonglong),
            ]

        class ExtendedLimitInformation(ctypes.Structure):
            _fields_ = [
                ("BasicLimitInformation", BasicLimitInformation),
                ("IoInfo", IoCounters),
                ("ProcessMemoryLimit", ctypes.c_size_t),
                ("JobMemoryLimit", ctypes.c_size_t),
                ("PeakProcessMemoryUsed", ctypes.c_size_t),
                ("PeakJobMemoryUsed", ctypes.c_size_t),
            ]

        self._ctypes = ctypes
        self._wintypes = wintypes
        self._extended_type = ExtendedLimitInformation
        self._kernel = ctypes.WinDLL("kernel32", use_last_error=True)
        self._kernel.CreateJobObjectW.restype = wintypes.HANDLE
        self._kernel.SetInformationJobObject.argtypes = [
            wintypes.HANDLE, ctypes.c_int, wintypes.LPVOID, wintypes.DWORD
        ]
        self._kernel.SetInformationJobObject.restype = wintypes.BOOL
        self._kernel.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
        self._kernel.OpenProcess.restype = wintypes.HANDLE
        self._kernel.AssignProcessToJobObject.argtypes = [wintypes.HANDLE, wintypes.HANDLE]
        self._kernel.AssignProcessToJobObject.restype = wintypes.BOOL
        self._kernel.CloseHandle.argtypes = [wintypes.HANDLE]
        self._kernel.CloseHandle.restype = wintypes.BOOL
        self._kernel.TerminateJobObject.argtypes = [wintypes.HANDLE, wintypes.UINT]
        self._kernel.TerminateJobObject.restype = wintypes.BOOL
        self._kernel.QueryInformationJobObject.argtypes = [
            wintypes.HANDLE, ctypes.c_int, wintypes.LPVOID, wintypes.DWORD,
            ctypes.POINTER(wintypes.DWORD),
        ]
        self._kernel.QueryInformationJobObject.restype = wintypes.BOOL

        handle = self._kernel.CreateJobObjectW(None, None)
        if not handle:
            raise ContainmentUnavailable("CreateJobObjectW_failed")
        self._handle = handle
        info = ExtendedLimitInformation()
        flags = 0x0002 | 0x0004 | 0x0008 | 0x0100 | 0x0200 | 0x2000
        info.BasicLimitInformation.LimitFlags = flags
        info.BasicLimitInformation.PerProcessUserTimeLimit = cpu_seconds * 10_000_000
        info.BasicLimitInformation.PerJobUserTimeLimit = cpu_seconds * 10_000_000
        info.BasicLimitInformation.ActiveProcessLimit = max_processes
        info.ProcessMemoryLimit = memory_bytes
        info.JobMemoryLimit = memory_bytes
        ok = self._kernel.SetInformationJobObject(
            handle, 9, ctypes.byref(info), ctypes.sizeof(info)
        )
        if not ok:
            error = ctypes.get_last_error()
            self.close()
            raise ContainmentUnavailable(f"SetInformationJobObject_failed:{error}")

    def attach(self, pid: int) -> None:
        access = 0x0100 | 0x0001 | 0x0400
        process = self._kernel.OpenProcess(access, False, int(pid))
        if not process:
            raise ContainmentUnavailable(
                f"OpenProcess_for_job_assignment_failed:{self._ctypes.get_last_error()}"
            )
        try:
            if not self._kernel.AssignProcessToJobObject(self._handle, process):
                raise ContainmentUnavailable(
                    f"AssignProcessToJobObject_failed:{self._ctypes.get_last_error()}"
                )
        finally:
            self._kernel.CloseHandle(process)

    def terminate(self) -> None:
        if self._handle:
            self._kernel.TerminateJobObject(self._handle, 1)

    def snapshot(self) -> dict[str, int]:
        info = self._extended_type()
        returned = self._wintypes.DWORD()
        ok = self._kernel.QueryInformationJobObject(
            self._handle, 9, self._ctypes.byref(info),
            self._ctypes.sizeof(info), self._ctypes.byref(returned)
        )
        if not ok:
            return {}
        return {
            "job_peak_process_memory_bytes": int(info.PeakProcessMemoryUsed),
            "job_peak_memory_bytes": int(info.PeakJobMemoryUsed),
            "job_process_memory_limit_bytes": int(info.ProcessMemoryLimit),
            "job_memory_limit_bytes": int(info.JobMemoryLimit),
            "job_active_process_limit": int(info.BasicLimitInformation.ActiveProcessLimit),
            "job_limit_flags": int(info.BasicLimitInformation.LimitFlags),
        }

    def close(self) -> str | None:
        if self._handle:
            handle = self._handle
            # Explicit termination is the primary descendant-cleanup guarantee;
            # KILL_ON_JOB_CLOSE remains a second kernel-enforced safety net.
            self.terminate()
            self._handle = None
            if not self._kernel.CloseHandle(handle):
                return f"CloseHandle_job_failed:{self._ctypes.get_last_error()}"
        return None


def create_platform_containment(limits):
    """Return a hard OS containment lease when this host supports one."""
    if os.name == "nt":
        return WindowsJobObject(limits.memory_bytes, limits.cpu_seconds, limits.max_processes)
    if sys.platform.startswith("linux"):
        lease = CgroupV2Lease.discover(limits.memory_bytes, limits.max_processes)
        hard_required = limits.require_hard_memory or os.environ.get("MORROW_REQUIRE_CGROUP_V2") == "1"
        if lease is None and hard_required:
            raise ContainmentUnavailable("cgroup_v2_memory_controller_unavailable")
        return lease
    if limits.require_hard_memory:
        raise ContainmentUnavailable("hard_memory_containment_unavailable")
    return None

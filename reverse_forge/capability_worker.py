"""POSIX/Windows capability worker with parent-controlled publication."""
from __future__ import annotations
import json, math, multiprocessing, os, pickle, signal, stat, sys, tempfile, threading, time
from dataclasses import dataclass
from typing import Any, Callable
try:
    import resource
except ImportError:
    resource = None

from reverse_forge.worker_containment import (
    ContainmentUnavailable, create_platform_containment,
)

class WorkerExecutionError(RuntimeError):
    def __init__(self, message, *, resource_metrics=None):
        super().__init__(message)
        self.resource_metrics = resource_metrics

class WorkerTimedOut(WorkerExecutionError): pass
class WorkerCancelled(WorkerExecutionError): pass
class WorkerResourceExceeded(WorkerExecutionError): pass

@dataclass(frozen=True)
class WorkerLimits:
    cpu_seconds: int = 120
    wall_seconds: float = 150.0
    memory_bytes: int = 1024 * 1024 * 1024
    input_bytes: int = 64 * 1024 * 1024
    output_bytes: int = 16 * 1024 * 1024
    file_bytes: int = 64 * 1024 * 1024
    max_processes: int = 64
    require_hard_memory: bool = False

    def __post_init__(self):
        for name in (
            "cpu_seconds", "memory_bytes", "input_bytes", "output_bytes",
            "file_bytes", "max_processes",
        ):
            value = getattr(self, name)
            if isinstance(value, bool) or not isinstance(value, int) or value < 1:
                raise ValueError("worker_limit_invalid:" + name)
        if (
            isinstance(self.wall_seconds, bool)
            or not isinstance(self.wall_seconds, (int, float))
            or self.wall_seconds <= 0
            or self.wall_seconds > 3600
            or not math.isfinite(self.wall_seconds)
        ):
            raise ValueError("worker_limit_invalid:wall_seconds")
        if not isinstance(self.require_hard_memory, bool):
            raise ValueError("worker_limit_invalid:require_hard_memory")

def _directory_size_bytes(root):
    total = 0
    for current, directories, filenames in os.walk(root, followlinks=False):
        directories[:] = [name for name in directories if not os.path.islink(os.path.join(current, name))]
        for name in filenames:
            path = os.path.join(current, name)
            try:
                info = os.stat(path, follow_symlinks=False)
            except OSError:
                continue
            if stat.S_ISREG(info.st_mode):
                total += info.st_size
    return total

def _vms():
    try:
        with open("/proc/self/statm", encoding="ascii") as handle:
            return int(handle.read().split()[0]) * os.sysconf("SC_PAGE_SIZE")
    except Exception:
        return 0

def _peak_rss_bytes():
    """Return process peak RSS with explicit platform units; never guess units."""
    if resource is None:
        return None, "unavailable"
    try:
        value = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
        if isinstance(value, bool) or not isinstance(value, (int, float)) or value < 0:
            return None, "unavailable"
        if sys.platform.startswith("linux"):
            return int(value * 1024), "getrusage_ru_maxrss_kib"
        if sys.platform == "darwin" or "bsd" in sys.platform:
            return int(value), "getrusage_ru_maxrss_bytes"
        return None, "unsupported_platform_units"
    except Exception:
        return None, "unavailable"

def _watch_parent(parent_pid, cgroup_path=None):
    while True:
        time.sleep(0.1)
        if os.getppid() == parent_pid:
            continue
        if cgroup_path:
            try:
                group = os.fspath(cgroup_path)
                # Move the watcher out, then empty and remove its old group.
                with open(os.path.join(os.path.dirname(group), "cgroup.procs"), "w", encoding="ascii") as handle:
                    handle.write(str(os.getpid()))
                with open(os.path.join(group, "cgroup.kill"), "w", encoding="ascii") as handle:
                    handle.write("1")
                deadline = time.monotonic() + 0.8
                while time.monotonic() < deadline:
                    try:
                        with open(os.path.join(group, "cgroup.events"), encoding="ascii") as handle:
                            events = handle.read()
                        if "populated 0" in events:
                            os.rmdir(group)
                            break
                    except OSError:
                        break
                    time.sleep(0.02)
            except OSError:
                pass
        try:
            os.killpg(os.getpid(), signal.SIGKILL)
        except OSError:
            os._exit(127)


def _entry(conn, start_gate, hard_memory_enforced, parent_pid, cgroup_path, scratch_path, runner, args, kwargs, limits):
    started = time.monotonic()
    try:
        if os.name == "posix":
            os.setsid()
            threading.Thread(
                target=_watch_parent,
                args=(parent_pid, cgroup_path),
                daemon=True,
                name="morrow-worker-parent-guard",
            ).start()
        if os.name == "nt" and scratch_path:
            os.environ["TMP"] = scratch_path
            os.environ["TEMP"] = scratch_path
            os.environ["TMPDIR"] = scratch_path
            tempfile.tempdir = scratch_path
        if not start_gate.wait(timeout=20):
            raise RuntimeError("worker_parent_containment_handshake_timeout")
        if os.name == "posix":
            if resource is None:
                raise RuntimeError("posix_resource_limits_unavailable")
            resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
            resource.setrlimit(resource.RLIMIT_CPU, (limits.cpu_seconds, limits.cpu_seconds + 1))
            resource.setrlimit(resource.RLIMIT_FSIZE, (limits.file_bytes, limits.file_bytes))
            baseline = _vms()
            if baseline:
                # cgroup memory.max is the hard resident-memory ceiling. Give
                # virtual mappings extra headroom so RLIMIT_AS does not mask it.
                address_allowance = max(limits.memory_bytes * 4, 1024 * 1024 * 1024) if hard_memory_enforced else limits.memory_bytes
                ceiling = baseline + address_allowance
                resource.setrlimit(resource.RLIMIT_AS, (ceiling, ceiling))
        value = runner(*args, **kwargs)
        payload = json.dumps(
            value, sort_keys=True, separators=(",", ":"), ensure_ascii=False,
            allow_nan=False,
        ).encode()
        times = os.times()
        peak_rss_bytes, peak_rss_source = _peak_rss_bytes()
        terminal_metrics = {
            "worker_wall_seconds": time.monotonic() - started,
            "worker_cpu_seconds": times.user + times.system,
            "worker_peak_rss_bytes": peak_rss_bytes,
            "worker_peak_rss_source": peak_rss_source,
        }
        if len(payload) > limits.output_bytes:
            envelope = {
                "status": "resource_exceeded",
                "reason": "worker_output_limit",
                "output_bytes": len(payload),
                **terminal_metrics,
            }
        else:
            envelope = {
                "status": "completed",
                "payload": payload.decode(),
                **terminal_metrics,
            }
        conn.send_bytes(json.dumps(envelope).encode())
    except MemoryError:
        try:
            times = os.times()
            peak_rss_bytes, peak_rss_source = _peak_rss_bytes()
            conn.send_bytes(json.dumps({
                "status": "resource_exceeded",
                "reason": "worker_memory_exhausted",
                "worker_wall_seconds": time.monotonic() - started,
                "worker_cpu_seconds": times.user + times.system,
                "worker_peak_rss_bytes": peak_rss_bytes,
                "worker_peak_rss_source": peak_rss_source,
            }).encode())
        except Exception:
            pass
    except BaseException as exc:
        try:
            kind = type(exc).__name__
            status = "resource_exceeded" if kind == "ResourceBudgetExceeded" else (
                "cancelled" if kind == "AnalysisCancelled" else "failed"
            )
            times = os.times()
            peak_rss_bytes, peak_rss_source = _peak_rss_bytes()
            conn.send_bytes(json.dumps({
                "status": status,
                "error": (kind + ": " + str(exc))[:2000],
                "worker_wall_seconds": time.monotonic() - started,
                "worker_cpu_seconds": times.user + times.system,
                "worker_peak_rss_bytes": peak_rss_bytes,
                "worker_peak_rss_source": peak_rss_source,
            }).encode())
        except Exception:
            pass
    finally:
        conn.close()

class _PickleSizeLimiter:
    def __init__(self, maximum: int):
        self.maximum = maximum
        self.size = 0

    def write(self, chunk: bytes) -> int:
        self.size += len(chunk)
        if self.size > self.maximum:
            raise WorkerResourceExceeded(
                f"worker_input_limit_exceeded:{self.size}>{self.maximum}"
            )
        return len(chunk)

def _validate_picklable_input(runner, args, kwargs, limits: WorkerLimits) -> int:
    sink = _PickleSizeLimiter(limits.input_bytes)
    try:
        pickle.Pickler(sink, protocol=pickle.HIGHEST_PROTOCOL).dump(
            (runner, args, kwargs, limits)
        )
    except WorkerResourceExceeded:
        raise
    except Exception as exc:
        raise WorkerExecutionError(
            "worker_spawn_input_not_serializable:" + type(exc).__name__
        ) from exc
    return sink.size

def _kill_process_tree(proc, containment):
    if containment is not None:
        try:
            containment.terminate()
        finally:
            # A failed attach means the process may not yet belong to the
            # cgroup/job. Kill the process handle as a second, direct guard.
            if proc.is_alive():
                proc.kill()
        return
    if os.name == "posix" and proc.pid:
        try:
            os.killpg(proc.pid, signal.SIGKILL)
            return
        except ProcessLookupError:
            pass
        except OSError:
            pass
    if proc.is_alive():
        proc.kill()

def _failure_metrics(proc, containment, started, input_size, limits, status, reason):
    metrics = {
        "worker_status": status,
        "worker_failure_reason": str(reason)[:500],
        "worker_wall_seconds": max(0.0, time.monotonic() - started),
        "worker_cpu_seconds": None,
        "worker_exit_code": proc.exitcode,
        "worker_pid": proc.pid,
        "worker_start_method": "spawn",
        "worker_input_bytes": input_size,
        "worker_peak_rss_bytes": None,
        "worker_peak_rss_source": "unavailable_after_termination",
        "containment_mode": containment.mode if containment is not None else "rlimit_as_only",
        "worker_memory_limit_bytes": limits.memory_bytes,
        "worker_memory_enforcement": (
            "cgroup_v2_hard_limit" if containment is not None and containment.mode.startswith("cgroup_v2")
            else "windows_job_object_hard_limit" if containment is not None and containment.mode == "windows_job_object"
            else "rlimit_as_virtual_address_space_only"
        ),
    }
    if containment is not None:
        try:
            metrics.update(containment.snapshot())
            cpu_usec = metrics.get("cgroup_cpu_usage_usec")
            if isinstance(cpu_usec, int) and cpu_usec >= 0:
                metrics["worker_cpu_seconds"] = cpu_usec / 1_000_000
                metrics["worker_cpu_enforcement"] = "cgroup_v2_aggregate_usage_monitor"
            else:
                metrics["worker_cpu_enforcement"] = "rlimit_cpu_per_process"
        except Exception as exc:
            metrics["containment_snapshot_error"] = type(exc).__name__
    else:
        metrics["worker_cpu_enforcement"] = "rlimit_cpu_per_process"
    return metrics


def _raise_worker_exit_without_result(proc, containment, started, input_size, limits):
    metrics = _failure_metrics(
        proc, containment, started, input_size, limits,
        "failed", "worker_exited_without_result",
    )
    # A worker killed by RLIMIT_CPU or aggregate cgroup accounting may close
    # the multiprocessing pipe before it can send a result envelope.
    cpu_usec = metrics.get("cgroup_cpu_usage_usec")
    if isinstance(cpu_usec, int) and cpu_usec > limits.cpu_seconds * 1_000_000:
        metrics["worker_status"] = "resource_exceeded"
        metrics["worker_failure_reason"] = "worker_cpu_time_limit_exceeded"
        metrics["worker_cpu_seconds"] = cpu_usec / 1_000_000
        metrics["worker_cpu_enforcement"] = "cgroup_v2_aggregate_usage_monitor"
        raise WorkerResourceExceeded(
            "worker_cpu_time_limit_exceeded", resource_metrics=metrics
        )
    sigxcpu = getattr(signal, "SIGXCPU", None)
    if sigxcpu is not None and proc.exitcode == -int(sigxcpu):
        metrics["worker_status"] = "resource_exceeded"
        metrics["worker_failure_reason"] = "worker_cpu_time_limit_exceeded"
        metrics["worker_cpu_enforcement"] = "rlimit_cpu_per_process"
        raise WorkerResourceExceeded(
            "worker_cpu_time_limit_exceeded", resource_metrics=metrics
        )
    # A cgroup OOM kill closes the multiprocessing pipe without an envelope.
    # Preserve the kernel's event evidence and classify it as a resource limit,
    # not as an unexplained worker crash.
    if int(metrics.get("cgroup_pids_event_max", 0)) > 0:
        metrics["worker_status"] = "resource_exceeded"
        metrics["worker_failure_reason"] = "worker_process_limit_exceeded"
        raise WorkerResourceExceeded(
            "worker_process_limit_exceeded", resource_metrics=metrics
        )
    if int(metrics.get("cgroup_memory_event_oom_kill", 0)) > 0:
        metrics["worker_status"] = "resource_exceeded"
        metrics["worker_failure_reason"] = "worker_cgroup_memory_limit_exceeded"
        raise WorkerResourceExceeded(
            "worker_cgroup_memory_limit_exceeded", resource_metrics=metrics
        )
    raise WorkerExecutionError(
        "worker_exited_without_result", resource_metrics=metrics
    )


def run_isolated_callable(
    runner: Callable[..., Any], *args: Any, limits: WorkerLimits | None = None,
    cancel_check=None, **kwargs: Any,
):
    if not callable(runner):
        raise TypeError("worker_runner_must_be_callable")
    limits = limits or WorkerLimits()
    if "spawn" not in multiprocessing.get_all_start_methods():
        raise WorkerExecutionError("spawn_worker_unavailable")
    input_size = _validate_picklable_input(runner, args, kwargs, limits)
    try:
        containment = create_platform_containment(limits)
    except ContainmentUnavailable as exc:
        raise WorkerExecutionError(str(exc)) from exc
    ctx = multiprocessing.get_context("spawn")
    recv, send = ctx.Pipe(duplex=False)
    start_gate = ctx.Event()
    scratch_dir = tempfile.TemporaryDirectory(prefix="morrow-worker-") if os.name == "nt" else None
    scratch_path = scratch_dir.name if scratch_dir is not None else None
    proc = ctx.Process(
        target=_entry,
        args=(
            send, start_gate,
            bool(containment and containment.mode.startswith("cgroup_v2")),
            os.getpid(),
            os.fspath(containment.path) if containment and hasattr(containment, "path") else None,
            scratch_path, runner, args, kwargs, limits,
        ),
        daemon=False,
    )
    started = time.monotonic()
    started_process = False
    metrics = None
    scratch_bytes_observed = 0
    try:
        proc.start()
        started_process = True
        send.close()
        if containment is not None:
            try:
                containment.attach(proc.pid)
            except Exception as exc:
                _kill_process_tree(proc, containment)
                proc.join(timeout=2)
                metrics = _failure_metrics(
                    proc, containment, started, input_size, limits,
                    "failed", "worker_containment_attach_failed",
                )
                raise WorkerExecutionError(
                    "worker_containment_attach_failed:" + type(exc).__name__,
                    resource_metrics=metrics,
                ) from exc
        start_gate.set()
        deadline = started + float(limits.wall_seconds)
        while True:
            try:
                result_ready = recv.poll(0.02)
            except (BrokenPipeError, EOFError, OSError) as exc:
                proc.join(timeout=0)
                if not proc.is_alive():
                    _raise_worker_exit_without_result(
                        proc, containment, started, input_size, limits
                    )
                metrics = _failure_metrics(
                    proc, containment, started, input_size, limits,
                    "failed", "worker_result_pipe_poll_failed",
                )
                raise WorkerExecutionError(
                    "worker_result_pipe_poll_failed", resource_metrics=metrics
                ) from exc
            if result_ready:
                break
            if containment is not None and hasattr(containment, "cpu_usage_usec"):
                cpu_usec = containment.cpu_usage_usec()
                if cpu_usec is not None and cpu_usec > limits.cpu_seconds * 1_000_000:
                    _kill_process_tree(proc, containment)
                    proc.join(timeout=2)
                    metrics = _failure_metrics(
                        proc, containment, started, input_size, limits,
                        "resource_exceeded", "worker_cpu_time_limit_exceeded",
                    )
                    final_cpu_usec = metrics.get("cgroup_cpu_usage_usec", cpu_usec)
                    metrics["worker_cpu_seconds"] = final_cpu_usec / 1_000_000
                    metrics["worker_cpu_enforcement"] = "cgroup_v2_aggregate_usage_monitor"
                    raise WorkerResourceExceeded(
                        "worker_cpu_time_limit_exceeded", resource_metrics=metrics
                    )
            if started_process and not proc.is_alive():
                proc.join(timeout=0)
                try:
                    result_pending = recv.poll()
                except (BrokenPipeError, EOFError, OSError):
                    result_pending = False
                if not result_pending:
                    _raise_worker_exit_without_result(
                        proc, containment, started, input_size, limits
                    )
            if scratch_path is not None:
                scratch_bytes_observed = max(scratch_bytes_observed, _directory_size_bytes(scratch_path))
                if scratch_bytes_observed > limits.file_bytes:
                    _kill_process_tree(proc, containment)
                    proc.join(timeout=2)
                    metrics = _failure_metrics(proc, containment, started, input_size, limits, "resource_exceeded", "worker_file_growth_limit")
                    metrics.update({"worker_file_growth_enforcement": "windows_temp_scratch_polling", "worker_file_bytes_limit": limits.file_bytes, "worker_scratch_bytes_observed": scratch_bytes_observed})
                    raise WorkerResourceExceeded("worker_file_growth_limit", resource_metrics=metrics)
            if cancel_check is not None and cancel_check():
                _kill_process_tree(proc, containment)
                proc.join(timeout=2)
                metrics = _failure_metrics(
                    proc, containment, started, input_size, limits,
                    "cancelled", "worker_cancelled_by_parent",
                )
                raise WorkerCancelled("worker_cancelled_by_parent", resource_metrics=metrics)
            if time.monotonic() >= deadline:
                _kill_process_tree(proc, containment)
                proc.join(timeout=2)
                metrics = _failure_metrics(
                    proc, containment, started, input_size, limits,
                    "timed_out", "worker_wall_clock_limit_exceeded",
                )
                raise WorkerTimedOut(
                    "worker_wall_clock_limit_exceeded", resource_metrics=metrics
                )
        try:
            raw = recv.recv_bytes(limits.output_bytes + 8192)
        except (EOFError, BrokenPipeError, OSError) as exc:
            proc.join(timeout=2)
            if not proc.is_alive():
                try:
                    _raise_worker_exit_without_result(
                        proc, containment, started, input_size, limits
                    )
                except WorkerExecutionError as classified:
                    raise classified from exc
            metrics = _failure_metrics(
                proc, containment, started, input_size, limits,
                "failed", "worker_result_pipe_read_failed",
            )
            raise WorkerExecutionError(
                "worker_result_pipe_read_failed", resource_metrics=metrics
            ) from exc
        proc.join(timeout=2)
        if scratch_path is not None:
            scratch_bytes_observed = max(scratch_bytes_observed, _directory_size_bytes(scratch_path))
            if scratch_bytes_observed > limits.file_bytes:
                metrics = _failure_metrics(proc, containment, started, input_size, limits, "resource_exceeded", "worker_file_growth_limit")
                metrics.update({"worker_file_growth_enforcement": "windows_temp_scratch_polling", "worker_file_bytes_limit": limits.file_bytes, "worker_scratch_bytes_observed": scratch_bytes_observed})
                raise WorkerResourceExceeded("worker_file_growth_limit", resource_metrics=metrics)
        if proc.is_alive():
            _kill_process_tree(proc, containment)
            proc.join(timeout=2)
        envelope = json.loads(raw.decode())
        metrics = {
            "worker_wall_seconds": envelope.get("worker_wall_seconds", time.monotonic() - started),
            "worker_cpu_seconds": envelope.get("worker_cpu_seconds"),
            "worker_exit_code": proc.exitcode,
            "worker_pid": proc.pid,
            "worker_start_method": "spawn",
            "worker_input_bytes": input_size,
            "worker_peak_rss_bytes": envelope.get("worker_peak_rss_bytes"),
            "worker_peak_rss_source": envelope.get("worker_peak_rss_source", "unavailable"),
            "containment_mode": containment.mode if containment is not None else "rlimit_as_only",
            "worker_status": envelope.get("status"),
            "worker_failure_reason": envelope.get("reason", envelope.get("error")),
            "worker_output_bytes": envelope.get("output_bytes"),
            "worker_memory_limit_bytes": limits.memory_bytes,
            "worker_file_bytes_limit": limits.file_bytes,
            "worker_file_growth_enforcement": "windows_temp_scratch_polling" if scratch_path is not None else "posix_rlimit_fsize" if os.name == "posix" else "unavailable",
            "worker_scratch_bytes_observed": scratch_bytes_observed if scratch_path is not None else None,
            "worker_memory_enforcement": (
                "cgroup_v2_hard_limit" if containment is not None and containment.mode.startswith("cgroup_v2")
                else "windows_job_object_hard_limit" if containment is not None and containment.mode == "windows_job_object"
                else "rlimit_as_virtual_address_space_only"
            ),
        }
        peak_rss = metrics["worker_peak_rss_bytes"]
        if peak_rss is not None and (
            isinstance(peak_rss, bool) or not isinstance(peak_rss, int) or peak_rss < 0
        ):
            raise WorkerExecutionError("worker_peak_rss_metric_invalid")
        if not isinstance(metrics["worker_peak_rss_source"], str):
            raise WorkerExecutionError("worker_peak_rss_source_invalid")
        if containment is not None:
            metrics.update(containment.snapshot())
        cpu_usec = metrics.get("cgroup_cpu_usage_usec")
        if isinstance(cpu_usec, int) and cpu_usec >= 0:
            metrics["worker_cpu_seconds"] = cpu_usec / 1_000_000
            metrics["worker_cpu_enforcement"] = "cgroup_v2_aggregate_usage_monitor"
            if cpu_usec > limits.cpu_seconds * 1_000_000:
                metrics["worker_status"] = "resource_exceeded"
                metrics["worker_failure_reason"] = "worker_cpu_time_limit_exceeded"
                raise WorkerResourceExceeded(
                    "worker_cpu_time_limit_exceeded", resource_metrics=metrics
                )
        else:
            metrics["worker_cpu_enforcement"] = "rlimit_cpu_per_process"
        if int(metrics.get("cgroup_pids_event_max", 0)) > 0:
            metrics["worker_status"] = "resource_exceeded"
            metrics["worker_failure_reason"] = "worker_process_limit_exceeded"
            raise WorkerResourceExceeded(
                "worker_process_limit_exceeded", resource_metrics=metrics
            )
        if envelope.get("status") == "resource_exceeded":
            raise WorkerResourceExceeded(
                str(envelope.get("error", envelope.get("reason", "worker_resource_exceeded"))),
                resource_metrics=metrics,
            )
        if envelope.get("status") == "cancelled":
            raise WorkerCancelled(
                str(envelope.get("error", "worker_cancelled")), resource_metrics=metrics
            )
        if envelope.get("status") == "failed":
            raise WorkerExecutionError(
                str(envelope.get("error", "worker_failed")), resource_metrics=metrics
            )
        if envelope.get("status") != "completed" or proc.exitcode != 0:
            raise WorkerExecutionError("worker_abnormal_exit:" + str(proc.exitcode))
        payload = envelope.get("payload")
        if not isinstance(payload, str) or len(payload.encode()) > limits.output_bytes:
            raise WorkerResourceExceeded("worker_output_limit_parent_validation")
        return json.loads(payload), metrics
    except EOFError as exc:
        proc.join(timeout=1)
        metrics = _failure_metrics(
            proc, containment, started, input_size, limits,
            "abnormal_exit", "worker_exited_without_result",
        )
        if metrics.get("cgroup_memory_event_oom_kill", 0) > 0:
            metrics["worker_status"] = "resource_exceeded"
            raise WorkerResourceExceeded(
                "worker_cgroup_memory_limit_exceeded", resource_metrics=metrics
            ) from exc
        if proc.exitcode in (-getattr(signal, "SIGXCPU", 24), 152):
            metrics["worker_status"] = "resource_exceeded"
            raise WorkerResourceExceeded(
                "worker_cpu_limit_exceeded", resource_metrics=metrics
            ) from exc
        if proc.exitcode in (-getattr(signal, "SIGKILL", 9), 137):
            metrics["worker_status"] = "resource_exceeded"
            raise WorkerResourceExceeded(
                "worker_terminated_by_resource_limit_or_signal", resource_metrics=metrics
            ) from exc
        raise WorkerExecutionError(
            "worker_exited_without_result:" + str(proc.exitcode),
            resource_metrics=metrics,
        ) from exc
    finally:
        recv.close()
        try:
            send.close()
        except OSError:
            pass
        if started_process:
            if containment is not None or os.name == "posix":
                _kill_process_tree(proc, containment)
            elif proc.is_alive():
                proc.kill()
            if proc.is_alive():
                proc.join(timeout=2)
        if containment is not None:
            cleanup_error = containment.close()
            if cleanup_error and metrics is not None:
                metrics["containment_cleanup_error"] = cleanup_error
        if scratch_dir is not None:
            scratch_dir.cleanup()

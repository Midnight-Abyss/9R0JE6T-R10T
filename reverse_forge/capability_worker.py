"""POSIX capability worker with parent-controlled publication."""
from __future__ import annotations
import json, multiprocessing, os, pickle, signal, time
from dataclasses import dataclass
from typing import Any, Callable, Dict
try:
    import resource
except ImportError:
    resource = None

class WorkerExecutionError(RuntimeError): pass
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
    def __post_init__(self):
        for n in ("cpu_seconds", "memory_bytes", "input_bytes", "output_bytes", "file_bytes"):
            v=getattr(self,n)
            if isinstance(v,bool) or not isinstance(v,int) or v<1: raise ValueError("worker_limit_invalid:"+n)
        if isinstance(self.wall_seconds,bool) or not isinstance(self.wall_seconds,(int,float)) or self.wall_seconds<=0:
            raise ValueError("worker_limit_invalid:wall_seconds")

def _vms():
    try:
        with open("/proc/self/statm",encoding="ascii") as f: return int(f.read().split()[0])*os.sysconf("SC_PAGE_SIZE")
    except Exception: return 0

def _entry(conn, runner, args, kwargs, limits):
    start=time.monotonic()
    try:
        os.setsid()
        if resource is None: raise RuntimeError("posix_resource_limits_unavailable")
        resource.setrlimit(resource.RLIMIT_CORE,(0,0))
        resource.setrlimit(resource.RLIMIT_CPU,(limits.cpu_seconds,limits.cpu_seconds+1))
        resource.setrlimit(resource.RLIMIT_FSIZE,(limits.file_bytes,limits.file_bytes))
        baseline=_vms()
        if baseline:
            ceiling=baseline+limits.memory_bytes
            resource.setrlimit(resource.RLIMIT_AS,(ceiling,ceiling))
        value=runner(*args,**kwargs)
        payload=json.dumps(value,sort_keys=True,separators=(",",":"),ensure_ascii=False,allow_nan=False).encode()
        if len(payload)>limits.output_bytes:
            env={"status":"resource_exceeded","reason":"worker_output_limit","output_bytes":len(payload)}
        else:
            t=os.times()
            env={"status":"completed","payload":payload.decode(),"worker_wall_seconds":time.monotonic()-start,"worker_cpu_seconds":t.user+t.system}
        conn.send_bytes(json.dumps(env).encode())
    except MemoryError:
        try: conn.send_bytes(b'{"status":"resource_exceeded","reason":"worker_memory_exhausted"}')
        except Exception: pass
    except BaseException as e:
        try:
            kind = type(e).__name__
            status = "resource_exceeded" if kind == "ResourceBudgetExceeded" else (
                "cancelled" if kind == "AnalysisCancelled" else "failed"
            )
            conn.send_bytes(json.dumps({"status":status,"error":(kind+": "+str(e))[:2000]}).encode())
        except Exception: pass
    finally: conn.close()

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


def run_isolated_callable(runner: Callable[...,Any], *args: Any, limits: WorkerLimits|None=None,
                          cancel_check=None, **kwargs: Any):
    if not callable(runner): raise TypeError("worker_runner_must_be_callable")
    limits=limits or WorkerLimits()
    if os.name!="posix" or "spawn" not in multiprocessing.get_all_start_methods():
        raise WorkerExecutionError("posix_spawn_worker_unavailable")
    input_size = _validate_picklable_input(runner, args, kwargs, limits)
    ctx=multiprocessing.get_context("spawn")
    recv,send=ctx.Pipe(duplex=False)
    proc=ctx.Process(target=_entry,args=(send,runner,args,kwargs,limits),daemon=False)
    start=time.monotonic()
    proc.start(); send.close()
    try:
        deadline = start + float(limits.wall_seconds)
        while not recv.poll(0.05):
            if cancel_check is not None and cancel_check():
                try: os.killpg(proc.pid, signal.SIGKILL)
                except ProcessLookupError: pass
                proc.join(timeout=2)
                raise WorkerCancelled("worker_cancelled_by_parent")
            if time.monotonic() >= deadline:
                try: os.killpg(proc.pid,signal.SIGKILL)
                except ProcessLookupError: pass
                proc.join(timeout=2)
                raise WorkerTimedOut("worker_wall_clock_limit_exceeded")
        raw=recv.recv_bytes(limits.output_bytes+8192)
        proc.join(timeout=2)
        if proc.is_alive(): proc.kill(); proc.join()
        env=json.loads(raw.decode())
        metrics={"worker_wall_seconds":env.get("worker_wall_seconds",time.monotonic()-start),
                 "worker_cpu_seconds":env.get("worker_cpu_seconds"),"worker_exit_code":proc.exitcode,
                 "worker_pid":proc.pid,"worker_start_method":"spawn","worker_input_bytes":input_size}
        if env.get("status")=="resource_exceeded": raise WorkerResourceExceeded(str(env.get("error",env.get("reason","worker_resource_exceeded"))))
        if env.get("status")=="cancelled": raise WorkerCancelled(str(env.get("error","worker_cancelled")))
        if env.get("status")=="failed": raise WorkerExecutionError(str(env.get("error","worker_failed")))
        if env.get("status")!="completed" or proc.exitcode!=0: raise WorkerExecutionError("worker_abnormal_exit:"+str(proc.exitcode))
        payload=env.get("payload")
        if not isinstance(payload,str) or len(payload.encode())>limits.output_bytes: raise WorkerResourceExceeded("worker_output_limit_parent_validation")
        return json.loads(payload),metrics
    except EOFError as e:
        proc.join(timeout=1)
        if proc.exitcode in (-signal.SIGXCPU,152): raise WorkerResourceExceeded("worker_cpu_limit_exceeded") from e
        if proc.exitcode in (-signal.SIGKILL,137): raise WorkerResourceExceeded("worker_terminated_by_resource_limit_or_signal") from e
        raise WorkerExecutionError("worker_exited_without_result:"+str(proc.exitcode)) from e
    finally:
        recv.close()
        if proc.is_alive(): proc.kill(); proc.join()


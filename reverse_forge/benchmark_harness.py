"""Reproducible, read-only benchmark harness for the unified static pipeline."""

from __future__ import annotations

import hashlib
import math
import os
import platform
import statistics
import sys
import time
from pathlib import Path
from typing import Any

from reverse_forge.analysis_orchestrator import AnalysisOrchestrator


SCHEMA_VERSION = 1
MAX_TRIALS = 30
MAX_WARMUPS = 10


def _target_identity(path: Path) -> dict[str, Any]:
    digest = hashlib.sha256()
    size = 0
    with path.open("rb") as stream:
        while True:
            chunk = stream.read(1024 * 1024)
            if not chunk:
                break
            size += len(chunk)
            digest.update(chunk)
    return {"sha256": digest.hexdigest(), "size_bytes": size}


def _percentile(values: list[float], percentile: float) -> float:
    ordered = sorted(values)
    index = max(0, min(len(ordered) - 1, math.ceil(percentile * len(ordered)) - 1))
    return round(ordered[index], 4)


def _summary(values: list[float]) -> dict[str, float]:
    if not values:
        return {}
    return {
        "mean_ms": round(statistics.mean(values), 4),
        "median_ms": round(statistics.median(values), 4),
        "stdev_ms": round(statistics.stdev(values), 4) if len(values) > 1 else 0.0,
        "min_ms": round(min(values), 4),
        "max_ms": round(max(values), 4),
        "p95_ms": _percentile(values, 0.95),
        "p99_ms": _percentile(values, 0.99),
    }


def _run_once(path: Path, objective: str, max_steps: int) -> dict[str, Any]:
    started_wall = time.perf_counter()
    started_cpu = time.process_time()
    state = AnalysisOrchestrator(str(path), objective=objective).run(max_steps=max_steps)
    wall_ms = (time.perf_counter() - started_wall) * 1000.0
    cpu_ms = (time.process_time() - started_cpu) * 1000.0
    completed = list(state.completed_commands)
    failed = list(state.failed_commands)
    policy_rejections = list(getattr(state, "policy_rejections", []) or [])
    stop_reason = state.stop_reason
    run_status = (
        "failed" if failed
        else "partial" if policy_rejections or stop_reason == "max_steps_reached"
        else "completed"
    )
    return {
        "status": run_status,
        "wall_ms": round(wall_ms, 4),
        "cpu_ms": round(cpu_ms, 4),
        "completed_command_count": len(completed),
        "failed_command_count": len(failed),
        "policy_rejection_count": len(policy_rejections),
        "completed_commands": completed,
        "failed_commands": failed,
        "fact_count": len(state.facts),
        "function_count": len(state.facts.get("functions", []) or []),
        "stop_reason": stop_reason,
    }


def run_static_benchmark(
    target_path: str,
    *,
    trials: int = 5,
    warmup_runs: int = 1,
    max_steps: int = 100,
    objective: str = "general",
) -> dict[str, Any]:
    """Measure unified static analysis; never launches the target artifact."""
    if isinstance(trials, bool) or not isinstance(trials, int) or not 1 <= trials <= MAX_TRIALS:
        raise ValueError(f"trials must be an integer between 1 and {MAX_TRIALS}")
    if isinstance(warmup_runs, bool) or not isinstance(warmup_runs, int) or not 0 <= warmup_runs <= MAX_WARMUPS:
        raise ValueError(f"warmup_runs must be an integer between 0 and {MAX_WARMUPS}")
    if isinstance(max_steps, bool) or not isinstance(max_steps, int) or not 1 <= max_steps <= 1000:
        raise ValueError("max_steps must be an integer between 1 and 1000")
    if objective not in {"general", "network", "persistence", "credential-access", "vulnerability-research"}:
        raise ValueError("unsupported benchmark objective")

    path = Path(target_path).expanduser().resolve(strict=True)
    if not path.is_file():
        raise ValueError("benchmark target must be a regular file")
    identity_before = _target_identity(path)

    first = _run_once(path, objective, max_steps)
    warmups = [_run_once(path, objective, max_steps) for _ in range(warmup_runs)]
    measured = [_run_once(path, objective, max_steps) for _ in range(trials)]

    identity_after = _target_identity(path)
    if identity_after != identity_before:
        raise RuntimeError("benchmark target changed during measurement")

    wall_values = [row["wall_ms"] for row in measured]
    cpu_values = [row["cpu_ms"] for row in measured]
    all_runs = [first, *warmups, *measured]
    failed_runs = sum(row["status"] == "failed" for row in all_runs)
    partial_runs = sum(row["status"] == "partial" for row in all_runs)
    return {
        "schema_version": SCHEMA_VERSION,
        "benchmark": "morrow.unified_static_analysis",
        "overall_status": "failed" if failed_runs else "partial" if partial_runs else "completed",
        "target": {
            "path": str(path),
            "sha256": identity_before["sha256"],
            "size_bytes": identity_before["size_bytes"],
            "unchanged_during_run": True,
        },
        "configuration": {
            "objective": objective,
            "max_steps": max_steps,
            "trials": trials,
            "warmup_runs": warmup_runs,
        },
        "cache_conditions": {
            "first_invocation_measured_separately": True,
            "warmups_precede_repeated_trials": True,
            "process_model": "same process; fresh orchestrator instance per run",
            "os_page_cache": "uncontrolled",
            "os_cache_flush_attempted": False,
            "interpretation": "first invocation and repeated-run measurements are not claims of OS cold-cache and warm-cache isolation",
        },
        "environment": {
            "platform": platform.platform(),
            "system": platform.system(),
            "release": platform.release(),
            "machine": platform.machine(),
            "processor": platform.processor() or None,
            "cpu_count": os.cpu_count(),
            "python": sys.version,
            "executable": sys.executable,
            "command_line": list(sys.argv),
        },
        "first_invocation": first,
        "warmup_results": warmups,
        "repeated_run_summary": {
            "wall_time": _summary(wall_values),
            "cpu_time": _summary(cpu_values),
            "successful_trials": sum(row["status"] == "completed" for row in measured),
            "partial_trials": sum(row["status"] == "partial" for row in measured),
            "failed_trials": sum(row["status"] == "failed" for row in measured),
        },
        "repeated_runs": measured,
        "limitations": [
            "OS page-cache state is not controlled or flushed.",
            "Timing includes orchestrator construction and static analysis, not target process execution.",
            "Python CPU time is process-wide and can include background activity.",
            "Results are environment-specific; compare only runs with disclosed, compatible environments.",
            "Heuristic analysis output is not a ground-truth accuracy score.",
        ],
    }

"""
Phase 8: Automated Reverse-Engineering Analysis Orchestrator.

This module is intentionally deterministic: structured facts are the source of truth.
A planner selects the next registered command from dependencies, target facts, and
unresolved questions. No LLM output is allowed to mutate execution policy directly.
"""

from __future__ import annotations

import copy
from contextlib import contextmanager
import hashlib
import json
import math
import marshal
import mmap
import os
import re
import tempfile
import time
import uuid
from io import BytesIO
from dataclasses import asdict, dataclass, field, replace
from types import CodeType
from typing import Any, Callable, Dict, List, Optional, Set, Tuple, Union

from reverse_forge.binary_intel_engine import BinaryIntelEngine
from reverse_forge.correlation_engine import CorrelationEngine
from reverse_forge.whole_binary_function_indexer import WholeBinaryFunctionIndexer
from reverse_forge.capability_worker import (
    WorkerCancelled, WorkerExecutionError, WorkerLimits, WorkerResourceExceeded, WorkerTimedOut,
    run_isolated_callable,
)


def _execute_capability_in_worker(runner, state):
    facts = runner(state)
    if not isinstance(facts, dict):
        raise TypeError("Analysis command must return a facts dictionary")
    state.check_memory_budget()
    budget = state._resource_budget.snapshot() if state._resource_budget is not None else None
    memory_observation = (
        state._resource_budget.memory_snapshot(
            observed_limit_bytes=state._max_observed_rss_bytes
        )
        if state._resource_budget is not None else {}
    )
    return {
        "facts": facts,
        "resource_budget": budget,
        "memory_observation": memory_observation,
        "state_updates": {
            "format": state.format,
            "architecture": state.architecture,
            "entry_point": state.entry_point,
        },
    }


class AnalysisCancelled(Exception):
    """Raised at safe analysis checkpoints when an operator cancels or a deadline expires."""


class ResourceBudgetExceeded(RuntimeError):
    """Raised before a command can publish facts after exhausting a resource budget."""


@dataclass
class AnalysisResourceBudget:
    """Per-command monotonic resource accounting with an explicit recursion guard.

    These are cooperative logical budgets, not an OS-enforced RSS limit. Native
    adapters and non-cooperative synchronous code still require process isolation.
    """

    limits: Dict[str, int] = field(default_factory=lambda: {
        "work_units": 2_000_000,
        "target_read_bytes": 512 * 1024 * 1024,
        "allocation_bytes": 256 * 1024 * 1024,
        "recursion_depth": 128,
    })
    consumed: Dict[str, int] = field(default_factory=dict)
    _depth: int = 0
    _rss_sample_count: int = 0
    _rss_peak_observed_bytes: int = 0
    _rss_last_observed_bytes: int = 0
    _rss_sampling_method: str = "unavailable"

    def __post_init__(self) -> None:
        allowed = {"work_units", "target_read_bytes", "allocation_bytes", "recursion_depth"}
        if set(self.limits) != allowed:
            raise ValueError("resource_budget_limits_must_define_exact_resource_set")
        for name, value in self.limits.items():
            if isinstance(value, bool) or not isinstance(value, int) or value < 1:
                raise ValueError(f"resource_budget_limit_invalid:{name}")
        self.consumed = {name: 0 for name in allowed}
        self.sample_process_rss()

    @staticmethod
    def rss_sampling_supported() -> bool:
        return os.name == "posix" and os.path.isfile("/proc/self/statm")

    def sample_process_rss(self) -> Optional[int]:
        """Sample current RSS at cooperative checkpoints, not continuously."""
        if not self.rss_sampling_supported():
            self._rss_sampling_method = "unavailable"
            return None
        try:
            with open("/proc/self/statm", "r", encoding="ascii") as source:
                fields = source.read(256).split()
            if len(fields) < 2:
                return None
            page_size = int(os.sysconf("SC_PAGE_SIZE"))
            resident = int(fields[1]) * page_size
            if resident < 0 or page_size <= 0:
                return None
        except (OSError, ValueError, TypeError):
            self._rss_sampling_method = "proc_statm_unavailable"
            return None
        self._rss_sampling_method = "linux_proc_statm_current_rss"
        self._rss_sample_count += 1
        self._rss_last_observed_bytes = resident
        self._rss_peak_observed_bytes = max(self._rss_peak_observed_bytes, resident)
        return resident

    def memory_snapshot(self, observed_limit_bytes: Optional[int] = None) -> Dict[str, Any]:
        return {
            "scope": "current_process_sampled_during_command",
            "sampling_method": self._rss_sampling_method,
            "sample_count": self._rss_sample_count,
            "last_rss_bytes": self._rss_last_observed_bytes or None,
            "peak_rss_bytes_observed": self._rss_peak_observed_bytes or None,
            "observed_limit_bytes": observed_limit_bytes,
            "limit_enforcement": (
                "cooperative_checkpoint_observation"
                if observed_limit_bytes is not None else "telemetry_only"
            ),
            "continuous_peak_guaranteed": False,
            "os_hard_limit": False,
        }

    def consume(self, resource: str, amount: int = 1) -> int:
        if resource not in self.limits or resource == "recursion_depth":
            raise ValueError(f"resource_budget_unknown_or_scoped_resource:{resource}")
        if isinstance(amount, bool) or not isinstance(amount, int) or amount < 0:
            raise ValueError("resource_budget_amount_must_be_non_negative_integer")
        attempted = self.consumed[resource] + amount
        if attempted > self.limits[resource]:
            raise ResourceBudgetExceeded(
                f"resource_budget_exhausted:{resource}:{attempted}>{self.limits[resource]}"
            )
        self.consumed[resource] = attempted
        return attempted

    @contextmanager
    def recursion(self):
        next_depth = self._depth + 1
        if next_depth > self.limits["recursion_depth"]:
            raise ResourceBudgetExceeded(
                f"resource_budget_exhausted:recursion_depth:{next_depth}>{self.limits['recursion_depth']}"
            )
        self._depth = next_depth
        try:
            yield next_depth
        finally:
            self._depth -= 1

    def snapshot(self) -> Dict[str, Any]:
        return {
            "limits": dict(self.limits),
            "consumed": dict(self.consumed),
            "recursion_depth_current": self._depth,
        }


MAX_TARGET_CACHE_BYTES = 256 * 1024 * 1024


def _read_file_chunks(
    path: str,
    *,
    cancel_check: Optional[Callable[[], None]] = None,
    max_bytes: Optional[int] = None,
    expected_sha256: Optional[str] = None,
    chunk_size: int = 1024 * 1024,
) -> bytes:
    """Read a target in bounded chunks, checking cancellation between reads.

    The helper never returns a partial buffer: cancellation and size-budget
    failures propagate before callers can publish analysis facts.
    """
    if cancel_check is not None and not callable(cancel_check):
        raise ValueError("cancel_check must be callable")
    if (
        isinstance(chunk_size, bool)
        or not isinstance(chunk_size, int)
        or not 4096 <= chunk_size <= 16 * 1024 * 1024
    ):
        raise ValueError("chunk_size must be between 4 KiB and 16 MiB")
    if max_bytes is not None and (
        isinstance(max_bytes, bool) or not isinstance(max_bytes, int) or max_bytes < 0
    ):
        raise ValueError("max_bytes must be a non-negative integer")

    if expected_sha256 is not None and (
        not isinstance(expected_sha256, str)
        or len(expected_sha256) != 64
        or any(char not in "0123456789abcdefABCDEF" for char in expected_sha256)
    ):
        raise ValueError("expected_sha256 must be a 64-character hexadecimal digest")

    buffer = BytesIO()
    digest = hashlib.sha256()
    total = 0
    with open(path, "rb") as stream:
        while True:
            if cancel_check is not None:
                cancel_check()
            chunk = stream.read(chunk_size)
            if not chunk:
                break
            total += len(chunk)
            if max_bytes is not None and total > max_bytes:
                raise ValueError("target_exceeds_read_budget")
            digest.update(chunk)
            buffer.write(chunk)
    if cancel_check is not None:
        cancel_check()
    if expected_sha256 is not None and digest.hexdigest().lower() != expected_sha256.lower():
        raise RuntimeError("target_hash_changed_during_analysis")
    return buffer.getvalue()


def _normalized_runner_code(code: CodeType) -> CodeType:
    constants = tuple(
        _normalized_runner_code(value) if isinstance(value, CodeType) else value
        for value in code.co_consts
    )
    return code.replace(
        co_filename="",
        co_firstlineno=1,
        co_consts=constants,
    )


def _runner_sha256(runner: Optional[Callable[..., Any]]) -> Optional[str]:
    if runner is None:
        return None
    function = getattr(runner, "__func__", runner)
    code = getattr(function, "__code__", None)
    if not isinstance(code, CodeType):
        return None
    if getattr(function, "__closure__", None):
        return None
    if getattr(function, "__defaults__", None) or getattr(function, "__kwdefaults__", None):
        return None
    return hashlib.sha256(marshal.dumps(_normalized_runner_code(code))).hexdigest()


def _hash_file_chunks(
    path: str,
    *,
    cancel_check: Optional[Callable[[], None]] = None,
    chunk_size: int = 1024 * 1024,
) -> Tuple[int, str]:
    """Hash a target incrementally without materializing the complete file."""
    digest = hashlib.sha256()
    total = 0
    if cancel_check is not None:
        cancel_check()
    with open(path, "rb") as source:
        initial_stat = os.fstat(source.fileno())
        while True:
            if cancel_check is not None:
                cancel_check()
            chunk = source.read(chunk_size)
            if not chunk:
                break
            total += len(chunk)
            digest.update(chunk)
        final_stat = os.fstat(source.fileno())
    if total != initial_stat.st_size or initial_stat.st_size != final_stat.st_size:
        raise RuntimeError("target_size_changed_during_preflight_hash")
    if cancel_check is not None:
        cancel_check()
    return total, digest.hexdigest()


def _copy_file_to_mmap_snapshot(
    path: str,
    *,
    expected_size: int,
    expected_sha256: Optional[str],
    cancel_check: Optional[Callable[[], None]] = None,
    max_bytes: Optional[int] = None,
    chunk_size: int = 1024 * 1024,
    map_readonly: bool = True,
) -> Tuple[Any, Optional[mmap.mmap]]:
    """Copy a verified target to a private file, optionally mapping the full file."""
    if isinstance(expected_size, bool) or not isinstance(expected_size, int) or expected_size < 0:
        raise ValueError("expected_size_must_be_non_negative")
    if max_bytes is not None and (
        isinstance(max_bytes, bool) or not isinstance(max_bytes, int) or max_bytes < 0
    ):
        raise ValueError("max_bytes_must_be_non_negative")
    if isinstance(chunk_size, bool) or not isinstance(chunk_size, int) or not 4096 <= chunk_size <= 16 * 1024 * 1024:
        raise ValueError("chunk_size_out_of_range")
    if cancel_check is not None:
        cancel_check()

    snapshot_file = tempfile.TemporaryFile(mode="w+b")
    try:
        digest = hashlib.sha256()
        total = 0
        with open(path, "rb") as source:
            initial_stat = os.fstat(source.fileno())
            if initial_stat.st_size != expected_size:
                raise RuntimeError("target_size_changed_during_analysis")
            if max_bytes is not None and initial_stat.st_size > max_bytes:
                raise ValueError("target_exceeds_read_budget")

            while True:
                if cancel_check is not None:
                    cancel_check()
                chunk = source.read(chunk_size)
                if not chunk:
                    break
                total += len(chunk)
                if max_bytes is not None and total > max_bytes:
                    raise ValueError("target_exceeds_read_budget")
                written = snapshot_file.write(chunk)
                if written != len(chunk):
                    raise OSError("incomplete_target_snapshot_write")
                digest.update(chunk)

            final_stat = os.fstat(source.fileno())

        if cancel_check is not None:
            cancel_check()
        if total != expected_size or initial_stat.st_size != final_stat.st_size:
            raise RuntimeError("target_size_changed_during_analysis")
        if expected_sha256 is not None and digest.hexdigest().lower() != expected_sha256.lower():
            raise RuntimeError("target_hash_changed_during_analysis")
        if total == 0:
            raise ValueError("cannot_memory_map_empty_target")

        snapshot_file.flush()
        snapshot_file.seek(0)
        if not map_readonly:
            return snapshot_file, None
        mapped = mmap.mmap(snapshot_file.fileno(), length=0, access=mmap.ACCESS_READ)
        return snapshot_file, mapped
    except Exception:
        snapshot_file.close()
        raise


@dataclass(frozen=True)
class AnalysisCommand:
    command_id: str
    description: str
    requires: Set[str] = field(default_factory=set)
    produces: Set[str] = field(default_factory=set)
    risk: str = "static"
    runner: Optional[Callable[["AnalysisState"], Dict[str, Any]]] = None
    replay_policy: str = "reconcile_required"
    isolated: bool = False

    def __post_init__(self) -> None:
        if self.replay_policy not in {"safe_repeat_read_only", "reconcile_required"}:
            raise ValueError(f"Unsupported command replay policy: {self.replay_policy}")
        if self.replay_policy == "safe_repeat_read_only":
            if str(self.risk).strip().lower() not in {"static", "read-only", "readonly"}:
                raise ValueError("Only explicitly read-only commands can be marked safe to repeat")
            if _runner_sha256(self.runner) is None:
                raise ValueError("Safe-repeat commands require a fingerprintable Python runner")

    def to_dict(self) -> Dict[str, Any]:
        d = asdict(self)
        d.pop("runner", None)
        d["requires"] = sorted(self.requires)
        d["produces"] = sorted(self.produces)
        d["runner_sha256"] = _runner_sha256(self.runner)
        return d


@dataclass
class CommandResult:
    command_id: str
    status: str
    started_at: float
    finished_at: float
    duration_ms: float
    produced: List[str]
    facts: Dict[str, Any] = field(default_factory=dict)
    error: Optional[str] = None
    resource_metrics: Dict[str, Any] = field(default_factory=dict)


@dataclass
class AnalysisState:
    target_path: str
    sha256: str
    size: int
    format: str = "Unknown"
    architecture: str = "Unknown"
    entry_point: Any = None
    facts: Dict[str, Any] = field(default_factory=dict)
    observations: List[str] = field(default_factory=list)
    unresolved_questions: List[str] = field(default_factory=list)
    completed_commands: List[str] = field(default_factory=list)
    failed_commands: List[str] = field(default_factory=list)
    results: List[CommandResult] = field(default_factory=list)
    objective: str = "general"
    investigation_target_rank: Optional[int] = None
    investigation_max_iterations: int = 3
    stop_reason: Optional[str] = None
    execution_started_at: Optional[float] = None
    execution_finished_at: Optional[float] = None
    policy_rejections: List[Dict[str, str]] = field(default_factory=list)
    _cancellation_check: Optional[Callable[[], bool]] = field(default=None, repr=False, compare=False)
    _resource_budget: Optional[AnalysisResourceBudget] = field(default=None, repr=False, compare=False)

    def consume_resource(self, resource: str, amount: int = 1) -> int:
        budget = self._resource_budget
        if budget is None:
            return 0
        return budget.consume(resource, amount)

    @contextmanager
    def resource_recursion(self):
        budget = self._resource_budget
        if budget is None:
            yield 0
            return
        with budget.recursion() as depth:
            yield depth

    _target_data: Optional[bytes] = field(default=None, repr=False, compare=False)
    _target_snapshot_file: Optional[Any] = field(default=None, repr=False, compare=False)
    _target_mmap: Optional[mmap.mmap] = field(default=None, repr=False, compare=False)
    _max_observed_rss_bytes: Optional[int] = field(default=None, repr=False, compare=False)

    def check_memory_budget(self) -> None:
        budget = self._resource_budget
        limit = self._max_observed_rss_bytes
        if budget is None:
            return
        current = budget.sample_process_rss()
        if limit is not None:
            if current is None:
                raise ResourceBudgetExceeded("resource_budget_unavailable:observed_rss_bytes")
            if current > limit:
                raise ResourceBudgetExceeded(
                    f"resource_budget_exhausted:observed_rss_bytes:{current}>{limit}"
                )

    def check_cancelled(self) -> None:
        self.consume_resource("work_units", 1)
        self.check_memory_budget()
        check = self._cancellation_check
        if check is not None and check():
            raise AnalysisCancelled("cancelled_at_cooperative_checkpoint")

    def read_target_bytes(
        self,
        *,
        max_bytes: Optional[int] = None,
        chunk_size: int = 1024 * 1024,
        _account_read: bool = True,
    ) -> bytes:
        """Read the bound target with cooperative cancellation and size checks."""
        self.check_cancelled()
        if _account_read:
            self.consume_resource("target_read_bytes", self.size)
            self.consume_resource("allocation_bytes", self.size)
        if self._target_mmap is not None:
            if len(self._target_mmap) != self.size:
                raise RuntimeError("target_size_changed_during_analysis")
            if max_bytes is not None and self.size > max_bytes:
                raise ValueError("target_exceeds_read_budget")
            return self._target_mmap[:]

        if self._target_snapshot_file is not None:
            if max_bytes is not None and self.size > max_bytes:
                raise ValueError("target_exceeds_read_budget")
            self.consume_resource("target_read_bytes", self.size)
            if self.size == 0:
                return b""
            # A prior range read may have published the immutable snapshot
            # without a whole-file mapping. Explicit whole-byte reads may
            # promote that same snapshot to a full mapping, never reread source.
            self._target_mmap = mmap.mmap(
                self._target_snapshot_file.fileno(), length=0, access=mmap.ACCESS_READ
            )
            return self._target_mmap[:]

        data = self._target_data
        if data is not None:
            if len(data) != self.size:
                raise RuntimeError("target_size_changed_during_analysis")
            if max_bytes is not None and len(data) > max_bytes:
                raise ValueError("target_exceeds_read_budget")
            return data

        expected_sha256 = self.sha256
        if (
            not isinstance(expected_sha256, str)
            or len(expected_sha256) != 64
            or any(char not in "0123456789abcdefABCDEF" for char in expected_sha256)
        ):
            expected_sha256 = None
        data = _read_file_chunks(
            self.target_path,
            cancel_check=self.check_cancelled,
            max_bytes=max_bytes,
            expected_sha256=expected_sha256,
            chunk_size=chunk_size,
        )
        if len(data) != self.size:
            raise RuntimeError("target_size_changed_during_analysis")
        if len(data) <= MAX_TARGET_CACHE_BYTES:
            self._target_data = data
        return data

    def read_target_buffer(
        self,
        *,
        max_bytes: Optional[int] = None,
        chunk_size: int = 1024 * 1024,
    ) -> Union[bytes, mmap.mmap]:
        """Return cached bytes for small targets or a verified read-only mmap for large ones."""
        self.check_cancelled()
        if self._target_data is not None:
            return self.read_target_bytes(max_bytes=max_bytes, chunk_size=chunk_size)
        if self._target_mmap is not None:
            if len(self._target_mmap) != self.size:
                raise RuntimeError("target_size_changed_during_analysis")
            if max_bytes is not None and self.size > max_bytes:
                raise ValueError("target_exceeds_read_budget")
            self.consume_resource("target_read_bytes", self.size)
            return self._target_mmap
        if self._target_snapshot_file is not None:
            if max_bytes is not None and self.size > max_bytes:
                raise ValueError("target_exceeds_read_budget")
            self.consume_resource("target_read_bytes", self.size)
            if self.size == 0:
                return b""
            self._target_mmap = mmap.mmap(
                self._target_snapshot_file.fileno(), length=0, access=mmap.ACCESS_READ
            )
            return self._target_mmap
        if self.size <= MAX_TARGET_CACHE_BYTES:
            return self.read_target_bytes(max_bytes=max_bytes, chunk_size=chunk_size)

        expected_sha256 = self.sha256
        if (
            not isinstance(expected_sha256, str)
            or len(expected_sha256) != 64
            or any(char not in "0123456789abcdefABCDEF" for char in expected_sha256)
        ):
            expected_sha256 = None
        self.consume_resource("target_read_bytes", self.size)
        snapshot_file, mapped = _copy_file_to_mmap_snapshot(
            self.target_path,
            expected_size=self.size,
            expected_sha256=expected_sha256,
            cancel_check=self.check_cancelled,
            max_bytes=max_bytes,
            chunk_size=chunk_size,
        )
        self._target_snapshot_file = snapshot_file
        self._target_mmap = mapped
        return mapped

    def read_target_range(
        self, offset: int, length: int, *, max_bytes: Optional[int] = None
    ) -> bytes:
        """Read a validated bounded range; copy only the requested bytes."""
        if not isinstance(offset, int) or isinstance(offset, bool):
            raise TypeError("target_range_offset_must_be_integer")
        if not isinstance(length, int) or isinstance(length, bool):
            raise TypeError("target_range_length_must_be_integer")
        if offset < 0 or length < 0 or offset > self.size or length > self.size - offset:
            raise ValueError("target_range_out_of_bounds")
        if max_bytes is not None:
            if not isinstance(max_bytes, int) or isinstance(max_bytes, bool):
                raise TypeError("target_range_budget_must_be_integer")
            if max_bytes < 0:
                raise ValueError("target_range_budget_must_be_non_negative")
            if length > max_bytes:
                raise ValueError("target_range_exceeds_read_budget")
        self.check_cancelled()
        self.consume_resource("target_read_bytes", length)
        self.consume_resource("allocation_bytes", length)
        if length == 0:
            return b""
        # Small targets retain the simple bytes cache. Large targets are copied
        # once into a hash-verified private snapshot, then accessed through
        # short-lived, allocation-granularity-aligned mmap windows.
        if self._target_data is None and self.size <= MAX_TARGET_CACHE_BYTES:
            # The first bounded read materializes the complete small-target
            # bytes cache. Account for that physical read and retained allocation
            # in addition to the requested range copy; later cache hits charge
            # only the requested range above.
            self.consume_resource("target_read_bytes", self.size)
            self.consume_resource("allocation_bytes", self.size)
        if self._target_data is not None or self.size <= MAX_TARGET_CACHE_BYTES:
            data = self.read_target_bytes(_account_read=False)
            self.check_cancelled()
            return data[offset:offset + length]
        if self._target_snapshot_file is None:
            # The immutable snapshot is copied in full even when the caller
            # requests a small range, so account for that physical input read.
            self.consume_resource("target_read_bytes", self.size)
            expected_sha256 = self.sha256
            if (
                not isinstance(expected_sha256, str)
                or len(expected_sha256) != 64
                or any(char not in "0123456789abcdefABCDEF" for char in expected_sha256)
            ):
                expected_sha256 = None
            snapshot_file, _ = _copy_file_to_mmap_snapshot(
                self.target_path,
                expected_size=self.size,
                expected_sha256=expected_sha256,
                cancel_check=self.check_cancelled,
                map_readonly=False,
            )
            self._target_snapshot_file = snapshot_file
        self.check_cancelled()
        granularity = mmap.ALLOCATIONGRANULARITY
        aligned_offset = offset - (offset % granularity)
        displacement = offset - aligned_offset
        mapping_length = displacement + length
        with mmap.mmap(
            self._target_snapshot_file.fileno(),
            length=mapping_length,
            access=mmap.ACCESS_READ,
            offset=aligned_offset,
        ) as window:
            result = window[displacement:displacement + length]
        self.check_cancelled()
        return result

    @staticmethod
    def _section_integer(value: Any, field_name: str) -> int:
        if isinstance(value, bool):
            raise TypeError(f"target_section_{field_name}_must_be_integer")
        if isinstance(value, int):
            parsed = value
        elif isinstance(value, str):
            token = value.strip()
            try:
                parsed = int(token, 16) if token.lower().startswith("0x") else int(token, 10)
            except ValueError as exc:
                raise ValueError(f"target_section_{field_name}_invalid") from exc
        else:
            raise TypeError(f"target_section_{field_name}_must_be_integer")
        if parsed < 0:
            raise ValueError(f"target_section_{field_name}_must_be_non_negative")
        return parsed

    def _target_section_range(self, section: Dict[str, Any]) -> Tuple[int, int]:
        if not isinstance(section, dict):
            raise TypeError("target_section_must_be_mapping")
        raw_offset = section.get("raw_offset")
        if raw_offset is None:
            raw_offset = section.get("offset")
        raw_size = section.get("raw_size")
        if raw_size is None:
            raw_size = section.get("size")
        if raw_offset is None or raw_size is None:
            raise ValueError("target_section_missing_raw_range")
        start = self._section_integer(raw_offset, "raw_offset")
        length = self._section_integer(raw_size, "raw_size")
        if start > self.size or length > self.size - start:
            raise ValueError("target_section_range_out_of_bounds")
        return start, length

    def read_target_section(
        self, section: Dict[str, Any], *, relative_offset: int = 0,
        length: Optional[int] = None, max_bytes: Optional[int] = None,
    ) -> bytes:
        """Read a validated file-backed section range from the immutable target snapshot."""
        start, section_size = self._target_section_range(section)
        relative = self._section_integer(relative_offset, "relative_offset")
        if relative > section_size:
            raise ValueError("target_section_range_out_of_bounds")
        if length is None:
            length = section_size - relative
        length = self._section_integer(length, "length")
        if length > section_size - relative:
            raise ValueError("target_section_range_out_of_bounds")
        return self.read_target_range(
            start + relative, length, max_bytes=max_bytes
        )

    def iter_target_section_chunks(
        self, section: Dict[str, Any], *, chunk_size: int = 1024 * 1024,
        relative_offset: int = 0, length: Optional[int] = None,
        max_bytes: Optional[int] = None,
    ):
        """Iterate a file-backed section without mapping or materializing it whole."""
        start, section_size = self._target_section_range(section)
        relative = self._section_integer(relative_offset, "relative_offset")
        if relative > section_size:
            raise ValueError("target_section_range_out_of_bounds")
        if length is None:
            length = section_size - relative
        length = self._section_integer(length, "length")
        if length > section_size - relative:
            raise ValueError("target_section_range_out_of_bounds")
        yield from self.iter_target_chunks(
            chunk_size=chunk_size, offset=start + relative,
            length=length, max_bytes=max_bytes,
        )

    def iter_target_chunks(
        self, *, chunk_size: int = 1024 * 1024, offset: int = 0,
        length: Optional[int] = None, max_bytes: Optional[int] = None,
    ):
        """Yield bounded immutable chunks from a validated target range."""
        if not isinstance(chunk_size, int) or isinstance(chunk_size, bool) or chunk_size <= 0:
            raise ValueError("target_chunk_size_must_be_positive")
        if not isinstance(offset, int) or isinstance(offset, bool):
            raise TypeError("target_range_offset_must_be_integer")
        if length is None:
            if offset < 0 or offset > self.size:
                raise ValueError("target_range_out_of_bounds")
            length = self.size - offset
        if not isinstance(length, int) or isinstance(length, bool):
            raise TypeError("target_range_length_must_be_integer")
        if offset < 0 or length < 0 or offset > self.size or length > self.size - offset:
            raise ValueError("target_range_out_of_bounds")
        if max_bytes is not None:
            if not isinstance(max_bytes, int) or isinstance(max_bytes, bool):
                raise TypeError("target_range_budget_must_be_integer")
            if max_bytes < 0 or length > max_bytes:
                raise ValueError("target_range_exceeds_read_budget")
        if length == 0:
            return
        end = offset + length
        cursor = offset
        while cursor < end:
            self.check_cancelled()
            next_cursor = min(cursor + chunk_size, end)
            yield self.read_target_range(cursor, next_cursor - cursor)
            cursor = next_cursor

    def close_target_snapshot(self) -> None:
        """Release the read-only mapping and its private backing file, if present."""
        mapped = self._target_mmap
        snapshot_file = self._target_snapshot_file
        self._target_mmap = None
        self._target_snapshot_file = None
        try:
            if mapped is not None:
                mapped.close()
        finally:
            if snapshot_file is not None:
                snapshot_file.close()

    def has(self, *facts: str) -> bool:
        return all(name in self.facts for name in facts)

    def add_facts(self, values: Dict[str, Any]) -> None:
        for key, value in values.items():
            self.facts[key] = value

    def context_packet(self) -> str:
        meta = self.facts.get("metadata", {})
        imports = list(meta.get("imported_symbols", []) or [])
        sections = list(meta.get("sections", []) or [])
        caps = self.facts.get("capabilities", [])
        lines = [
            "TARGET",
            f"- path: {self.target_path}",
            f"- sha256: {self.sha256}",
            f"- size: {self.size} bytes",
            f"- objective: {self.objective}",
            f"- format: {self.format}",
            f"- architecture: {self.architecture}",
            f"- entry: {self.entry_point}",
            "EXECUTABLE REGIONS",
        ]
        for sec in sections:
            if sec.get("executable"):
                lines.append(
                    f"- {sec.get('name', '?')} {sec.get('virtual_address', '?')} "
                    f"size={sec.get('virtual_size', sec.get('raw_size', '?'))}"
                )
        lines += [
            "KNOWN FUNCTIONS",
            f"- count: {len(self.facts.get('functions', []))}",
            "IMPORTS OF INTEREST",
        ]
        for name in imports[:25]:
            lines.append(f"- {name}")
        lines += ["BEHAVIORAL CAPABILITIES"]
        for cap in caps[:20]:
            lines.append(
                f"- {cap.get('name', cap.get('capability_id', '?'))} "
                f"[{cap.get('severity', 'INFO')}]"
            )
        targets = self.facts.get("analysis_targets", [])
        lines += ["PRIORITIZED FUNCTIONS"]
        for target in targets[:12]:
            lines.append(
                f"- {target.get('name')} @ {target.get('addr')} "
                f"score={target.get('score')} reason={'; '.join(target.get('reasons', []))}"
            )
        analyses = self.facts.get("function_analyses", [])
        lines += ["DEEP ANALYSIS"]
        for analysis in analyses[:12]:
            lines.append(
                f"- {analysis.get('name')} @ {analysis.get('addr')} "
                f"instructions={analysis.get('instruction_count', 0)} "
                f"cfg_blocks={analysis.get('cfg_blocks', 0)}"
            )
        lines += ["INTRA-PROCEDURAL REGISTER DATAFLOW"]
        for analysis in analyses[:12]:
            flow = analysis.get("register_dataflow", {})
            if flow:
                lines.append(
                    f"- {analysis.get('name')}: {flow.get('chain_count', 0)} "
                    "linear-order register def-use observations"
                )
                for chain in flow.get("chains", [])[:2]:
                    lines.append(
                        f"  {chain.get('register')}: {chain.get('definition_va')} "
                        f"({chain.get('definition_mnemonic')}) -> {chain.get('use_va')} "
                        f"({chain.get('use_mnemonic')}) [heuristic]"
                    )
        lines += ["CFG-AWARE REACHING DEFINITIONS"]
        for analysis in analyses[:12]:
            flow = analysis.get("cfg_register_dataflow", {})
            if flow:
                lines.append(
                    f"- {analysis.get('name')}: {flow.get('chain_count', 0)} "
                    f"reaching-definition observations across {flow.get('reachable_blocks', 0)} "
                    f"reachable blocks; converged={flow.get('converged', False)}"
                )
                for chain in flow.get("chains", [])[:3]:
                    lines.append(
                        f"  {chain.get('register')}: {chain.get('definition_va')} -> "
                        f"{chain.get('use_va')} [block {chain.get('block')}, heuristic]"
                    )
        lines += ["CFG-AWARE STACK-SLOT DATAFLOW"]
        for analysis in analyses[:12]:
            flow = analysis.get("cfg_stack_dataflow", {})
            if flow:
                lines.append(
                    f"- {analysis.get('name')}: {flow.get('chain_count', 0)} "
                    f"stack-slot def-use observations across {flow.get('reachable_blocks', 0)} "
                    f"reachable blocks; converged={flow.get('converged', False)}"
                )
                for chain in flow.get("chains", [])[:3]:
                    lines.append(
                        f"  {chain.get('slot')}: {chain.get('definition_va')} -> "
                        f"{chain.get('use_va')} [block {chain.get('block')}, heuristic]"
                    )

        lines += ["MEMORY API / BOUNDS TRIAGE"]
        for analysis in analyses[:12]:
            triage = analysis.get("memory_api_call_sites", {})
            for call_site in triage.get("call_sites", [])[:5]:
                lines.append(
                    f"- {analysis.get('name')} @ {call_site.get('call_va')}: "
                    f"{call_site.get('api')} ({call_site.get('kind')}); "
                    f"length={call_site.get('constant_length')}; {call_site.get('triage')}"
                )

        lines += ["OBJECT CAPACITY CORRELATION"]
        for analysis in analyses[:12]:
            capacity = analysis.get("object_capacity_correlation", {})
            for item in capacity.get("correlations", [])[:5]:
                lines.append(
                    f"- {analysis.get('name')} @ {item.get('call_va')}: "
                    f"{item.get('api')} status={item.get('status')}; "
                    f"capacity={item.get('capacity')}; length={item.get('copy_length')}; "
                    f"{item.get('triage')}"
                )

        memory_effects = self.facts.get("interprocedural_memory_effects", {})
        if memory_effects:
            summary = memory_effects.get("summary", {})
            lines += ["INTERPROCEDURAL MEMORY EFFECTS"]
            lines.append(
                f"- functions: {memory_effects.get('function_count', 0)}; "
                f"internal calls: {summary.get('internal_call_edges', 0)}; "
                f"external calls: {summary.get('external_call_sites', 0)}; "
                f"unresolved calls: {summary.get('unresolved_call_sites', 0)}; "
                f"unknown-effect functions: {summary.get('functions_with_unknown_effects', 0)}"
            )

        graph = self.facts.get("evidence_graph", {})
        if graph:
            lines += ["STATIC EVIDENCE GRAPH"]
            lines.append(
                f"- nodes: {graph.get('node_count', 0)}; edges: {graph.get('edge_count', 0)}; "
                f"functions={graph.get('node_counts', {}).get('function', 0)}; "
                f"instructions={graph.get('node_counts', {}).get('instruction', 0)}; "
                f"objects={graph.get('node_counts', {}).get('object', 0)}; "
                f"apis={graph.get('node_counts', {}).get('api', 0)}"
            )
            for edge in graph.get("edges", [])[:12]:
                lines.append(
                    f"- {edge.get('source')} -[{edge.get('kind')}]-> {edge.get('target')} "
                    f"[{edge.get('confidence', 'unknown')}]"
                )

        evidence_queries = self.facts.get("evidence_queries", {})
        if evidence_queries:
            lines += ["EVIDENCE GRAPH QUERIES"]
            lines.append(
                f"- object→API paths: {evidence_queries.get('summary', {}).get('object_api_paths', 0)}; "
                f"alias chains: {evidence_queries.get('summary', {}).get('alias_chains', 0)}"
            )
            for item in evidence_queries.get("object_api_paths", [])[:8]:
                lines.append(
                    f"- {' -> '.join(item.get('path', []))} "
                    f"[{item.get('confidence', 'unknown')}]"
                )

        investigation_targets = self.facts.get("investigation_targets", {})
        if investigation_targets:
            lines += ["INVESTIGATION QUEUE"]
            lines.append(
                f"- candidates: {investigation_targets.get('summary', {}).get('candidate_count', 0)}; "
                f"returned: {investigation_targets.get('summary', {}).get('returned_count', 0)}"
            )
            for item in investigation_targets.get("targets", [])[:10]:
                lines.append(
                    f"- #{item.get('rank')}: {item.get('kind')} score={item.get('score')} "
                    f"{' -> '.join(item.get('path', []))} [{item.get('confidence', 'unknown')}]"
                )

        investigation_strategy = self.facts.get("investigation_strategy", {})
        if investigation_strategy:
            lines += ["INVESTIGATION STRATEGY"]
            lines.append(
                f"- status: {investigation_strategy.get('status')}; "
                f"target=#{investigation_strategy.get('target_rank')}; "
                f"gaps={investigation_strategy.get('evidence_gap_count', 0)}"
            )
            for gap in investigation_strategy.get("evidence_gaps", [])[:6]:
                lines.append(f"- gap: {gap}")
            for strategy in investigation_strategy.get("strategies", [])[:5]:
                lines.append(
                    f"- {strategy.get('strategy_id')}: "
                    f"{strategy.get('reason')} "
                    f"[commands={','.join(strategy.get('analysis_commands', []))}]"
                )

        strategy_execution = self.facts.get("strategy_execution", {})
        if strategy_execution:
            lines += ["STRATEGY EXECUTION"]
            lines.append(
                f"- status: {strategy_execution.get('status')}; "
                f"strategy={strategy_execution.get('strategy_id')}; "
                f"evidence_changed={strategy_execution.get('evidence_changed', False)}"
            )
            for action in strategy_execution.get("actions", [])[:5]:
                lines.append(f"- action: {action.get('action')}")
            for command in strategy_execution.get("refreshed_commands", [])[:10]:
                lines.append(f"- refreshed: {command}")
            for command in strategy_execution.get("skipped_commands", [])[:10]:
                lines.append(f"- skipped: {command}")

        investigation_iteration = self.facts.get("investigation_iteration", {})
        if investigation_iteration:
            lines += ["INVESTIGATION ITERATION"]
            lines.append(
                f"- status: {investigation_iteration.get('status')}; "
                f"executions={investigation_iteration.get('iteration_count', 0)}/"
                f"{investigation_iteration.get('max_iterations', 0)}; "
                f"stop={investigation_iteration.get('stop_reason')}; "
                f"final_rank={investigation_iteration.get('final_target_rank')}"
            )
            lines.append(
                f"- retained execution records: {investigation_iteration.get('execution_history_count', 0)}; "
                f"final target id={investigation_iteration.get('final_target_id')}"
            )
            for item in investigation_iteration.get("execution_history", [])[:6]:
                delta = item.get("evidence_delta", {}) or {}
                changed_domains = ",".join(
                    key for key, value in delta.items() if value.get("changed")
                ) or "none"
                lines.append(
                    f"- {item.get('phase')} cycle {item.get('cycle')}: "
                    f"strategy={item.get('strategy_id')}; target={item.get('target_id')}; "
                    f"status={item.get('status')}; changed={changed_domains}"
                )
            for strategy_id in investigation_iteration.get("pending_strategy_ids", [])[:5]:
                lines.append(f"- pending strategy: {strategy_id}")

        investigation_focus = self.facts.get("investigation_focus", {})
        if investigation_focus:
            lines += ["SELECTED INVESTIGATION DETAIL"]
            lines.append(
                f"- status: {investigation_focus.get('status')}; "
                f"nodes: {len(investigation_focus.get('nodes', []))}; "
                f"edges: {len(investigation_focus.get('edges', []))}"
            )
            selected = investigation_focus.get("selected_target") or {}
            if selected:
                lines.append(
                    f"- target: #{selected.get('rank')} {selected.get('kind')} "
                    f"score={selected.get('score')} {' -> '.join(selected.get('path', []))}"
                )
            for edge in investigation_focus.get("edges", [])[:10]:
                lines.append(
                    f"- {edge.get('source')} -[{edge.get('kind')}]-> {edge.get('target')} "
                    f"[{edge.get('confidence', 'unknown')}]"
                )

        value_set_analysis = (self.facts.get("validated_value_set_analysis") or self.facts.get("value_set_analysis", {}) or {})
        if value_set_analysis:
            lines += ["STATIC VALUE-SET ANALYSIS"]
            lines.append(
                f"- status: {value_set_analysis.get('status')}; "
                f"functions: {value_set_analysis.get('function_count', 0)}; "
                f"instructions: {value_set_analysis.get('instruction_count', 0)}; "
                f"indirect-target candidates: {value_set_analysis.get('candidate_count', 0)}; "
                f"unresolved transfers: {value_set_analysis.get('unresolved_transfer_count', 0)}"
            )
            for candidate in value_set_analysis.get("candidates", [])[:12]:
                lines.append(
                    f"- {candidate.get('function')} @ {candidate.get('instruction_va')} "
                    f"-> {candidate.get('target_va')} "
                    f"[{candidate.get('flow_kind', 'indirect_control_transfer_candidate')}; "
                    f"{candidate.get('target_region_check', 'unknown')}; heuristic]"
                )
            for unresolved in value_set_analysis.get("unresolved_transfers", [])[:6]:
                lines.append(
                    f"- unresolved {unresolved.get('function')} @ "
                    f"{unresolved.get('instruction_va')}: {unresolved.get('reason')}"
                )

        taint_analysis = self.facts.get("taint_analysis", {}) or {}
        if taint_analysis:
            lines += ["STATIC TAINT REVIEW CANDIDATES"]
            lines.append(
                f"- status: {taint_analysis.get('status')}; "
                f"functions: {taint_analysis.get('function_count', 0)}; "
                f"instructions: {taint_analysis.get('instruction_count', 0)}; "
                f"candidates: {taint_analysis.get('candidate_count', 0)}"
            )
            for candidate in taint_analysis.get("candidates", [])[:10]:
                lines.append(
                    f"- {candidate.get('cwe_id')} {candidate.get('function')} -> "
                    f"{candidate.get('sink')} [{candidate.get('confidence', 'heuristic')}]"
                )

        relationship_summary = self.facts.get("relationship_summary", {})
        if relationship_summary:
            lines += ["INTERPROCEDURAL EVIDENCE"]
            lines.append(
                f"- call edges: {relationship_summary.get('call_relationships', 0)} "
                f"(internal={relationship_summary.get('internal_call_edges', 0)})"
            )
            lines.append(
                f"- candidate source-to-sink paths: {relationship_summary.get('candidate_paths', 0)}"
            )
            for path in self.facts.get("source_sink_paths", [])[:8]:
                lines.append(
                    f"- {path.get('source_function')} -> {path.get('sink_function')} "
                    f"via {' -> '.join(path.get('function_path', []))} "
                    f"[{path.get('confidence', 'unknown')}]"
                )
        lines += ["OBSERVATIONS"]
        lines.extend(f"- {x}" for x in self.observations[-20:])
        lines += ["UNRESOLVED QUESTIONS"]
        lines.extend(f"- {x}" for x in self.unresolved_questions[-20:])
        lines += ["COMPLETED COMMANDS"]
        lines.extend(f"- {x}" for x in self.completed_commands)
        return "\n".join(lines)

    CHECKPOINT_SCHEMA_VERSION = 1
    MAX_CHECKPOINT_BYTES = 32 * 1024 * 1024

    @classmethod
    def from_dict(
        cls,
        payload: Dict[str, Any],
        *,
        target_path: str,
        target_sha256: str,
        target_size: int,
        allowed_command_ids: Optional[Set[str]] = None,
    ) -> "AnalysisState":
        """Restore a bounded, versioned checkpoint without deserializing runners."""
        if not isinstance(payload, dict):
            raise ValueError("Analysis checkpoint must be an object")
        try:
            encoded = json.dumps(
                payload, sort_keys=True, separators=(",", ":"),
                ensure_ascii=False, allow_nan=False,
            ).encode("utf-8")
        except (TypeError, ValueError) as exc:
            raise ValueError("Analysis checkpoint is not finite JSON data") from exc
        if len(encoded) > cls.MAX_CHECKPOINT_BYTES:
            raise ValueError("Analysis checkpoint exceeds the 32 MiB restore limit")

        schema_version = payload.get("checkpoint_schema_version", 0)
        if isinstance(schema_version, bool) or not isinstance(schema_version, int):
            raise ValueError("Analysis checkpoint schema version is malformed")
        if schema_version not in {0, cls.CHECKPOINT_SCHEMA_VERSION}:
            raise ValueError(f"Unsupported analysis checkpoint schema version: {schema_version}")

        if os.path.abspath(str(payload.get("target_path", ""))) != os.path.abspath(target_path):
            raise ValueError("Analysis checkpoint target path mismatch")
        saved_hash = str(payload.get("sha256", "")).lower()
        if saved_hash != str(target_sha256).lower():
            raise ValueError("Analysis checkpoint target hash mismatch")
        saved_size = payload.get("size", -1)
        if isinstance(saved_size, bool) or not isinstance(saved_size, int) or saved_size != int(target_size):
            raise ValueError("Analysis checkpoint target size mismatch")

        allowed = {
            "checkpoint_schema_version",
            "target_path", "sha256", "size", "objective", "investigation_target_rank",
            "investigation_max_iterations", "stop_reason", "execution_started_at",
            "execution_finished_at", "policy_rejections", "format", "architecture",
            "entry_point", "facts", "observations", "unresolved_questions",
            "completed_commands", "failed_commands", "results", "context_packet",
        }
        if set(payload) - allowed:
            raise ValueError("Analysis checkpoint contains unknown fields")

        facts = payload.get("facts", {})
        observations = payload.get("observations", [])
        unresolved = payload.get("unresolved_questions", [])
        completed = payload.get("completed_commands", [])
        failed = payload.get("failed_commands", [])
        policy_rejections = payload.get("policy_rejections", [])
        if not isinstance(facts, dict):
            raise ValueError("Analysis checkpoint facts are malformed")
        for name, value, limit in (
            ("observations", observations, 10000),
            ("unresolved_questions", unresolved, 10000),
            ("completed_commands", completed, 1000),
            ("failed_commands", failed, 1000),
            ("policy_rejections", policy_rejections, 1000),
        ):
            if not isinstance(value, list) or len(value) > limit:
                raise ValueError(f"Analysis checkpoint {name} are malformed or excessive")
        if not all(isinstance(item, str) for item in observations + unresolved):
            raise ValueError("Analysis checkpoint observations are malformed")
        if not all(isinstance(item, str) and 0 < len(item) <= 128 for item in completed + failed):
            raise ValueError("Analysis checkpoint command identifiers are malformed")
        if len(set(completed)) != len(completed) or len(set(failed)) != len(failed):
            raise ValueError("Analysis checkpoint contains duplicate command identifiers")
        if set(completed) & set(failed):
            raise ValueError("Analysis checkpoint marks a command both completed and failed")
        if allowed_command_ids is not None:
            unknown_commands = (set(completed) | set(failed)) - set(allowed_command_ids)
            if unknown_commands:
                raise ValueError(
                    "Analysis checkpoint references commands absent from the current registry: "
                    + ", ".join(sorted(unknown_commands)[:8])
                )

        for key, value in (("objective", payload.get("objective", "general")),
                           ("format", payload.get("format", "Unknown")),
                           ("architecture", payload.get("architecture", "Unknown"))):
            if not isinstance(value, str) or len(value) > 256:
                raise ValueError(f"Analysis checkpoint {key} is malformed")
        max_iterations = payload.get("investigation_max_iterations", 3)
        if isinstance(max_iterations, bool) or not isinstance(max_iterations, int) or not 1 <= max_iterations <= 5:
            raise ValueError("Analysis checkpoint investigation iteration count is invalid")

        restored = cls(
            target_path=os.path.abspath(target_path), sha256=target_sha256,
            size=target_size, objective=str(payload.get("objective", "general")),
            investigation_target_rank=payload.get("investigation_target_rank"),
            investigation_max_iterations=max_iterations,
            format=str(payload.get("format", "Unknown")),
            architecture=str(payload.get("architecture", "Unknown")),
            entry_point=payload.get("entry_point"),
            facts=facts,
            observations=observations,
            unresolved_questions=unresolved,
            completed_commands=completed,
            failed_commands=failed,
            stop_reason=payload.get("stop_reason"),
            execution_started_at=payload.get("execution_started_at"),
            execution_finished_at=payload.get("execution_finished_at"),
            policy_rejections=policy_rejections,
        )
        results = payload.get("results", [])
        if not isinstance(results, list) or len(results) > 1000:
            raise ValueError("Analysis checkpoint results are malformed or excessive")
        restored_results = []
        seen_results = set()
        result_keys = {
            "command_id", "status", "started_at", "finished_at",
            "duration_ms", "produced", "facts", "error", "resource_metrics",
        }
        for item in results:
            if not isinstance(item, dict) or set(item) - result_keys:
                raise ValueError("Analysis checkpoint command result is malformed")
            command_id = item.get("command_id")
            status = item.get("status")
            produced = item.get("produced", [])
            result_facts = item.get("facts", {})
            if not isinstance(command_id, str) or (status != "CANCELLED" and command_id not in (set(completed) | set(failed))):
                raise ValueError("Analysis checkpoint result references an unrecorded command")
            if status == "CANCELLED" and allowed_command_ids is not None and command_id not in allowed_command_ids:
                raise ValueError("Cancelled checkpoint command is absent from the current registry")
            if command_id in seen_results:
                raise ValueError("Analysis checkpoint contains duplicate command results")
            if status not in {"COMPLETED", "FAILED", "BLOCKED", "CANCELLED"}:
                raise ValueError("Analysis checkpoint command result status is invalid")
            if status == "CANCELLED":
                if command_id in completed or command_id in failed:
                    raise ValueError("Cancelled checkpoint command must remain eligible for safe replay")
            elif (status == "COMPLETED") != (command_id in completed):
                raise ValueError("Analysis checkpoint command result conflicts with command state")
            if not isinstance(produced, list) or len(produced) > 100 or not all(isinstance(x, str) for x in produced):
                raise ValueError("Analysis checkpoint produced-fact list is malformed")
            if not isinstance(result_facts, dict):
                raise ValueError("Analysis checkpoint command result facts are malformed")
            resource_metrics = item.get("resource_metrics", {})
            if not isinstance(resource_metrics, dict):
                raise ValueError("Analysis checkpoint command resource metrics are malformed")
            for time_field in ("started_at", "finished_at", "duration_ms"):
                numeric = item.get(time_field)
                if isinstance(numeric, bool) or not isinstance(numeric, (int, float)) or not math.isfinite(float(numeric)):
                    raise ValueError("Analysis checkpoint command timing is malformed")
            if item["duration_ms"] < 0 or item["finished_at"] < item["started_at"]:
                raise ValueError("Analysis checkpoint command timing is inconsistent")
            error = item.get("error")
            if error is not None and (not isinstance(error, str) or len(error) > 2000):
                raise ValueError("Analysis checkpoint command error is malformed")
            restored_results.append(CommandResult(**item))
            seen_results.add(command_id)
        restored.results = restored_results
        return restored

    def to_dict(self) -> Dict[str, Any]:
        return {
            "checkpoint_schema_version": self.CHECKPOINT_SCHEMA_VERSION,
            "target_path": self.target_path,
            "sha256": self.sha256,
            "size": self.size,
            "objective": self.objective,
            "investigation_target_rank": self.investigation_target_rank,
            "investigation_max_iterations": self.investigation_max_iterations,
            "stop_reason": self.stop_reason,
            "execution_started_at": self.execution_started_at,
            "execution_finished_at": self.execution_finished_at,
            "policy_rejections": self.policy_rejections,
            "format": self.format,
            "architecture": self.architecture,
            "entry_point": self.entry_point,
            "facts": self.facts,
            "observations": self.observations,
            "unresolved_questions": self.unresolved_questions,
            "completed_commands": self.completed_commands,
            "failed_commands": self.failed_commands,
            "results": [asdict(r) for r in self.results],
            "context_packet": self.context_packet(),
        }


class AnalysisCommandRegistry:
    """Registry of deterministic analysis actions and their fact dependencies."""

    def __init__(self) -> None:
        self._commands: Dict[str, AnalysisCommand] = {}
        self._registering_defaults = True
        self._register_defaults()
        self._registering_defaults = False

    def register(self, command: AnalysisCommand) -> None:
        if command.command_id in self._commands:
            raise ValueError(f"Duplicate analysis command: {command.command_id}")
        if command.runner is None:
            raise ValueError(f"Command {command.command_id} has no runner")
        if self._registering_defaults and os.name == "posix" and not command.isolated:
            command = replace(command, isolated=True)
        self._commands[command.command_id] = command

    def get(self, command_id: str) -> AnalysisCommand:
        return self._commands[command_id]

    def list(self) -> List[AnalysisCommand]:
        return list(self._commands.values())

    def runnable(self, state: AnalysisState) -> List[AnalysisCommand]:
        return [
            c for c in self._commands.values()
            if c.command_id not in state.completed_commands
            and c.command_id not in state.failed_commands
            and state.has(*c.requires)
        ]

    def _register_defaults(self) -> None:
        self.register(AnalysisCommand(
            "identify_binary",
            "Identify format, architecture, entry point, sections, imports and exports.",
            produces={"metadata"},
            runner=self._identify_binary,
            replay_policy="safe_repeat_read_only",
        ))
        self.register(AnalysisCommand(
            "extract_strings",
            "Extract and categorize embedded strings.",
            requires={"metadata"},
            produces={"strings", "string_scan"},
            runner=self._extract_strings,
            replay_policy="safe_repeat_read_only",
        ))
        self.register(AnalysisCommand(
            "index_functions",
            "Recover whole-binary functions and boundaries.",
            requires={"metadata"},
            produces={"functions", "function_scan"},
            runner=self._index_functions,
            replay_policy="safe_repeat_read_only",
        ))
        self.register(AnalysisCommand(
            "detect_capabilities",
            "Correlate imports and strings into behavioral capabilities.",
            requires={"metadata", "strings"},
            produces={"capabilities", "capability_scan"},
            runner=self._detect_capabilities,
            replay_policy="safe_repeat_read_only",
        ))
        self.register(AnalysisCommand(
            "extract_xrefs",
            "Resolve direct control-flow and RIP-relative cross-references.",
            requires={"metadata", "functions"},
            produces={"xrefs", "xref_scan"},
            runner=self._extract_xrefs,
            replay_policy="safe_repeat_read_only",
        ))
        self.register(AnalysisCommand(
            "prioritize_functions",
            "Rank functions for deep analysis using accumulated static evidence.",
            requires={"metadata", "functions", "capabilities", "xrefs"},
            produces={"analysis_targets"},
            runner=self._prioritize_functions,
            replay_policy="safe_repeat_read_only",
        ))
        self.register(AnalysisCommand(
            "deep_analyze_functions",
            "Run bounded multi-IR analysis on prioritized functions.",
            requires={"metadata", "functions", "analysis_targets"},
            produces={"function_analyses"},
            runner=self._deep_analyze_functions,
            replay_policy="safe_repeat_read_only",
        ))
        self.register(AnalysisCommand(
            "analyze_value_sets",
            "Run bounded x64 value-set analysis and emit non-authoritative indirect-control-flow candidates.",
            requires={"function_analyses"},
            produces={"value_set_analysis"},
            runner=self._analyze_value_sets,
            replay_policy="safe_repeat_read_only",
        ))
        self.register(AnalysisCommand(
            "validate_value_set_targets",
            "Cross-check VSA candidates against recovered executable sections, function entries, CFG blocks, and instruction addresses.",
            requires={"metadata", "functions", "function_analyses", "value_set_analysis"},
            produces={"validated_value_set_analysis"},
            runner=self._validate_value_set_targets,
            replay_policy="safe_repeat_read_only",
        ))
        self.register(AnalysisCommand(
            "summarize_memory_effects",
            "Propagate evidence-derived global may-read/write effects across recovered direct calls; preserve unknown external and indirect effects.",
            requires={"function_analyses"},
            produces={"interprocedural_memory_effects"},
            runner=self._summarize_memory_effects,
            replay_policy="safe_repeat_read_only",
        ))
        self.register(AnalysisCommand(
            "analyze_taint_flows",
            "Run bounded UIL-based static taint analysis and emit review candidates.",
            requires={"function_analyses"},
            produces={"taint_analysis"},
            runner=self._analyze_taint_flows,
            replay_policy="safe_repeat_read_only",
        ))
        self.register(AnalysisCommand(
            "build_evidence_graph",
            "Normalize accumulated static analysis observations into a deterministic evidence graph.",
            requires={
                "function_analyses",
                "validated_value_set_analysis",
                "taint_analysis",
                "interprocedural_memory_effects",
                "strings",
                "xrefs",
            },
            produces={"evidence_graph"},
            runner=self._build_evidence_graph,
            replay_policy="safe_repeat_read_only",
        ))
        self.register(AnalysisCommand(
            "query_evidence_graph",
            "Run bounded deterministic queries over normalized evidence relationships.",
            requires={"evidence_graph"},
            produces={"evidence_queries"},
            runner=self._query_evidence_graph,
            replay_policy="safe_repeat_read_only",
        ))
        self.register(AnalysisCommand(
            "prioritize_investigations",
            "Rank evidence-backed investigation targets from accumulated static findings.",
            requires={"evidence_queries"},
            produces={"investigation_targets"},
            runner=self._prioritize_investigations,
            replay_policy="safe_repeat_read_only",
        ))
        self.register(AnalysisCommand(
            "expand_investigation",
            "Resolve the selected investigation target into a bounded evidence packet.",
            requires={"investigation_targets", "evidence_graph"},
            produces={"investigation_focus"},
            runner=self._expand_investigation,
            replay_policy="safe_repeat_read_only",
        ))
        self.register(AnalysisCommand(
            "plan_investigation_strategy",
            "Classify evidence gaps in the selected target and choose the next static analysis strategy.",
            requires={"investigation_focus", "evidence_graph"},
            produces={"investigation_strategy"},
            runner=self._plan_investigation_strategy,
            replay_policy="safe_repeat_read_only",
        ))
        self.register(AnalysisCommand(
            "execute_investigation_strategy",
            "Execute one bounded evidence-refresh strategy selected from the investigation plan.",
            requires={"investigation_strategy", "investigation_focus", "metadata", "functions", "analysis_targets"},
            produces={"strategy_execution"},
            runner=self._execute_investigation_strategy,
            replay_policy="safe_repeat_read_only",
        ))
        self.register(AnalysisCommand(
            "iterate_investigation",
            "Re-rank and refresh bounded investigation evidence until a deterministic stopping condition is reached.",
            requires={"strategy_execution", "investigation_focus", "investigation_targets", "evidence_graph", "evidence_queries"},
            produces={"investigation_iteration"},
            runner=self._iterate_investigation,
            replay_policy="safe_repeat_read_only",
        ))
        self.register(AnalysisCommand(
            "correlate_function_flows",
            "Build a bounded call graph and objective-specific source-to-sink evidence paths.",
            requires={"function_analyses", "analysis_targets"},
            produces={"function_relationships", "function_api_evidence", "source_sink_paths", "control_flow_recovery", "interprocedural_dataflow", "interprocedural_summaries"},
            runner=self._correlate_function_flows,
            replay_policy="safe_repeat_read_only",
        ))
        self.register(AnalysisCommand(
            "build_context",
            "Recompute the analyst context packet from accumulated facts.",
            requires={"metadata", "strings", "functions", "capabilities", "xrefs", "evidence_graph", "function_relationships"},
            produces={"context"},
            runner=self._build_context,
            replay_policy="safe_repeat_read_only",
        ))
        self.register(AnalysisCommand(
            "build_dossier",
            "Generate the final unified binary intelligence dossier.",
            requires={"metadata", "strings", "functions", "capabilities", "xrefs"},
            produces={"dossier"},
            runner=self._build_dossier,
            replay_policy="safe_repeat_read_only",
        ))

    @staticmethod
    def _identify_binary(state: AnalysisState) -> Dict[str, Any]:
        # Format probing needs only a bounded prefix; parser structures and
        # file-backed tables are fetched through the verified snapshot range API.
        prefix = state.read_target_range(0, min(state.size, 64))
        corr = CorrelationEngine()
        fmt = corr.identify_format(
            prefix, read_range=state.read_target_range, target_size=state.size
        )
        engine = BinaryIntelEngine(
            prefix, filepath=state.target_path,
            cancel_check=state.check_cancelled, extract_strings=False,
            read_range=state.read_target_range, binary_size=state.size,
        )
        metadata = dict(engine.metadata)
        metadata["detected_format"] = fmt
        state.format = fmt
        state.architecture = str(metadata.get("architecture", "Unknown"))
        state.entry_point = metadata.get("entry_point")
        return {"metadata": metadata}

    @staticmethod
    def _extract_strings(state: AnalysisState) -> Dict[str, Any]:
        """Scan bounded file-backed section ranges, retaining strings across chunk edges."""
        max_scan_bytes = 64 * 1024 * 1024
        chunk_size = 1024 * 1024
        max_string_bytes = 4096
        categories: Dict[str, List[str]] = {
            "urls": [], "ips": [], "paths": [], "registry": [], "general": []
        }
        seen: Dict[str, Set[str]] = {name: set() for name in categories}
        metadata = state.facts.get("metadata", {})
        sections = metadata.get("sections", []) if isinstance(metadata, dict) else []
        ranges: List[Tuple[int, int, Optional[Dict[str, Any]]]] = []
        if isinstance(sections, list):
            for section in sections[:8192]:
                state.check_cancelled()
                try:
                    start, length = state._target_section_range(section)
                except (TypeError, ValueError):
                    continue
                if length:
                    ranges.append((start, length, section))
        # Formats without normalized sections retain a bounded header-prefix fallback.
        used_section_ranges = bool(ranges)
        if not ranges and state.size:
            fallback_length = min(state.size, 2 * 1024 * 1024)
            ranges.append((0, fallback_length, None))
        else:
            fallback_length = 0

        scanned = 0
        truncated = bool(not used_section_ranges and fallback_length < state.size)

        def publish(raw: bytes) -> None:
            if not raw:
                return
            extracted = BinaryIntelEngine.extract_strings_from_bytes(raw, min_len=4)
            for category, values in extracted.items():
                target = categories[category]
                known = seen[category]
                cap = 200 if category == "general" else 1000
                for value in values:
                    if value not in known and len(target) < cap:
                        known.add(value)
                        target.append(value)

        for start, section_length, section in ranges:
            if scanned >= max_scan_bytes:
                truncated = True
                break
            take = min(section_length, max_scan_bytes - scanned)
            if take < section_length:
                truncated = True
            carry = b""
            if section is None:
                chunks = state.iter_target_chunks(
                    chunk_size=chunk_size, offset=start, length=take,
                    max_bytes=max_scan_bytes,
                )
            else:
                chunks = state.iter_target_section_chunks(
                    section, chunk_size=chunk_size, length=take,
                    max_bytes=max_scan_bytes,
                )
            for chunk in chunks:
                state.check_cancelled()
                combined = carry + chunk
                trailing = len(combined)
                while trailing > 0 and 0x20 <= combined[trailing - 1] <= 0x7e:
                    trailing -= 1
                # Keep at most 4 KiB of a printable run for the next chunk.
                carry_start = max(trailing, len(combined) - max_string_bytes)
                safe_end = carry_start if trailing < len(combined) else len(combined)
                publish(combined[:safe_end])
                carry = combined[carry_start:] if trailing < len(combined) else b""
                scanned += len(chunk)
            if carry:
                publish(carry)
            if scanned >= max_scan_bytes:
                break

        count = sum(len(values) for values in categories.values())
        state.observations.append(
            f"Extracted {count} categorized strings from {scanned} bounded section bytes."
        )
        return {"strings": categories, "string_scan": {
            "status": "bounded_partial" if truncated else "complete_for_selected_ranges",
            "bytes_scanned": scanned,
            "max_scan_bytes": max_scan_bytes,
            "chunk_size": chunk_size,
            "sections_scanned": len(ranges),
            "scope": "file_backed_sections" if used_section_ranges else "header_prefix_fallback",
        }}

    @staticmethod
    def _index_functions(state: AnalysisState) -> Dict[str, Any]:
        indexer = WholeBinaryFunctionIndexer(
            b"", state.facts["metadata"], cancel_check=state.check_cancelled,
            read_range=state.read_target_range, target_size=state.size,
        )
        functions = [
            asdict(fn) for fn in indexer.discover_all_functions(
                cancel_check=state.check_cancelled
            )
        ]
        scan_metadata = dict(indexer.function_discovery_metadata)
        state.observations.append(
            f"Indexed {len(functions)} function candidates "
            f"({scan_metadata.get('status', 'unknown')}; "
            f"{scan_metadata.get('bytes_scanned', 0)} code bytes scanned)."
        )
        return {"functions": functions, "function_scan": scan_metadata}

    @staticmethod
    def _detect_capabilities(state: AnalysisState) -> Dict[str, Any]:
        """Correlate parsed imports with bounded string facts; do not rematerialize the target."""
        state.check_cancelled()
        metadata = state.facts.get("metadata", {})
        strings = state.facts.get("strings", {})
        if not isinstance(metadata, dict) or not isinstance(strings, dict):
            raise ValueError("capability_evidence_must_be_mappings")
        caps = [asdict(item) for item in BinaryIntelEngine.detect_capabilities_from_evidence(
            metadata, strings
        )]
        string_scan = state.facts.get("string_scan", {})
        scan_status = (
            string_scan.get("status", "unknown")
            if isinstance(string_scan, dict) else "unknown"
        )
        complete = scan_status == "complete_for_selected_ranges"
        status = "complete_for_selected_ranges" if complete else "bounded_partial"
        for cap in caps:
            state.observations.append(
                f"Capability: {cap.get('name', cap.get('capability_id'))} "
                f"({cap.get('severity', 'INFO')})."
            )
        state.observations.append(
            f"Capability correlation produced {len(caps)} positive matches ({status})."
        )
        return {"capabilities": caps, "capability_scan": {
            "status": status,
            "string_scan_status": scan_status,
            "imports_considered": len(metadata.get("imported_symbols", []))
                if isinstance(metadata.get("imported_symbols", []), list) else 0,
            "strings_considered": sum(
                len(values) for values in strings.values() if isinstance(values, list)
            ),
            "matches": len(caps),
            "scope": "parsed_imports_and_bounded_string_facts",
        }}

    @staticmethod
    def _extract_xrefs(state: AnalysisState) -> Dict[str, Any]:
        """Scan a bounded entry-point code window without constructing a whole-file engine."""
        state.check_cancelled()
        metadata = state.facts.get("metadata", {})
        if not isinstance(metadata, dict):
            raise ValueError("xref_metadata_must_be_mapping")
        entry_va = AnalysisCommandRegistry._parse_address(metadata.get("entry_point")) or 0
        entry_off = AnalysisCommandRegistry._parse_address(metadata.get("entry_file_offset"))
        scope = "entrypoint_window"
        available = 0
        if entry_off is not None and 0 <= entry_off < state.size:
            offset = entry_off
            base_va = entry_va or 0x401000
            available = state.size - offset
        else:
            offset = 0
            base_va = entry_va or 0x401000
            sections = metadata.get("sections", [])
            if isinstance(sections, list):
                for section in sections[:8192]:
                    state.check_cancelled()
                    if not isinstance(section, dict) or not section.get("executable"):
                        continue
                    try:
                        section_offset, section_size = state._target_section_range(section)
                        section_va = AnalysisCommandRegistry._parse_address(
                            section.get("virtual_address") or section.get("address")
                        ) or 0
                    except (TypeError, ValueError):
                        continue
                    if section_size <= 0:
                        continue
                    if entry_va > 0 and section_va <= entry_va < section_va + section_size:
                        offset = section_offset + (entry_va - section_va)
                        base_va = entry_va
                        available = section_size - (entry_va - section_va)
                    else:
                        offset = section_offset
                        base_va = section_va or base_va
                        available = section_size
                    break
            if available <= 0:
                scope = "header_prefix_fallback"
                offset = 0
                available = state.size
        max_window_bytes = 512
        take = min(max_window_bytes, available, state.size - offset)
        code_slice = state.read_target_range(offset, take, max_bytes=max_window_bytes) if take else b""
        xrefs = [
            asdict(item) for item in BinaryIntelEngine.extract_xrefs_from_code_slice(
                code_slice, base_va=base_va, base_file_off=offset,
                file_size=state.size, max_xrefs=256,
                preview_reader=state.read_target_range,
            )
        ]
        state.check_cancelled()
        capped = len(xrefs) >= 256
        status = "bounded_partial" if capped or scope == "header_prefix_fallback" else "complete_for_entrypoint_window"
        state.observations.append(
            f"Resolved {len(xrefs)} static cross-references from {take} bounded code-window bytes ({status})."
        )
        return {"xrefs": xrefs, "xref_scan": {
            "status": status, "scope": scope, "bytes_scanned": take,
            "max_window_bytes": max_window_bytes, "window_offset": offset,
            "matches": len(xrefs), "result_limit": 256,
        }}

    @staticmethod
    def _parse_address(value: Any) -> Optional[int]:
        if value is None:
            return None
        if isinstance(value, int):
            return value
        text = str(value).strip()
        try:
            return int(text, 16 if text.lower().startswith("0x") else 10)
        except (TypeError, ValueError):
            return None

    @staticmethod
    def _prioritize_functions(state: AnalysisState) -> Dict[str, Any]:
        profiles = {
            "general": {
                "terms": {"virtualalloc", "virtualprotect", "writeprocessmemory",
                    "createremotethread", "winhttp", "wininet", "ws2_", "connect",
                    "recv", "send", "crypt", "regopen", "regset", "createfile",
                    "loadlibrary", "getprocaddress", "ptrace", "mmap", "mprotect",
                    "dlopen", "execve"},
                "capabilities": set(),
            },
            "network": {
                "terms": {"socket", "connect", "bind", "listen", "accept", "send",
                    "recv", "ws2_", "winhttp", "wininet", "internetopen",
                    "internetconnect", "httpsendrequest", "urlmon", "curl_easy",
                    "getaddrinfo", "gethostbyname", "dns", "ssl", "tls", "websocket"},
                "capabilities": {"network", "socket", "http", "communication"},
            },
            "persistence": {
                "terms": {"regsetvalue", "regcreatekey", "createservice",
                    "startservice", "changeserviceconfig", "schtasks", "taskschd",
                    "systemd", "launchd", "crontab", "autorun", "runonce",
                    "startup", "setwindowsservice", "writeprofile"},
                "capabilities": {"persistence", "registry", "service", "scheduled task"},
            },
            "credential-access": {
                "terms": {"lsass", "samdatabase", "lsaopen", "credread",
                    "credwrite", "cryptunprotect", "logonuser", "getaduser",
                    "dpapi", "keychain", "kerberos", "sekurlsa", "credential",
                    "password", "tokenprivileges"},
                "capabilities": {"credential", "password", "authentication", "account"},
            },
            "vulnerability-research": {
                "terms": {"memcpy", "memmove", "strcpy", "strcat", "sprintf",
                    "snprintf", "gets", "scanf", "recv", "read", "readfile",
                    "malloc", "realloc", "free", "heapalloc", "virtualalloc",
                    "mmap", "mprotect", "deserialize", "parser", "decode",
                    "packet", "bounds", "buffer", "copy"},
                "capabilities": {"memory", "buffer", "parser", "input"},
            },
        }
        objective = state.objective if state.objective in profiles else "general"
        profile = profiles[objective]
        terms = profile["terms"]
        functions = list(state.facts.get("functions", []))
        xrefs = [x for x in state.facts.get("xrefs", []) if isinstance(x, dict)]
        ranges = []
        for fn in functions:
            start_va = AnalysisCommandRegistry._parse_address(fn.get("va", fn.get("addr")))
            size = AnalysisCommandRegistry._parse_address(fn.get("size")) or 0
            if start_va is not None and size > 0:
                ranges.append((start_va, start_va + size, fn))

        # Attribute instruction-level references to the containing function.
        local_evidence: Dict[int, List[str]] = {id(fn): [] for fn in functions}
        local_xref_counts: Dict[int, int] = {id(fn): 0 for fn in functions}
        for xref in xrefs:
            source_va = AnalysisCommandRegistry._parse_address(xref.get("from_va"))
            if source_va is None:
                continue
            owner = next((fn for lo, hi, fn in ranges if lo <= source_va < hi), None)
            if owner is None:
                continue
            owner_key = id(owner)
            local_xref_counts[owner_key] = local_xref_counts.get(owner_key, 0) + 1
            preview = " ".join(str(xref.get(k, "")) for k in
                ("resolved_target_preview", "instruction", "xref_type")).lower()
            matched = sorted(term for term in terms if term in preview)
            for term in matched:
                evidence = f"xref:{term} at {xref.get('from_va', '?')}"
                if evidence not in local_evidence.setdefault(owner_key, []):
                    local_evidence[owner_key].append(evidence)

        targets = []
        for fn in functions:
            name = str(fn.get("name", ""))
            lname = name.lower()
            score = 0
            reasons = []
            kind = str(fn.get("kind", "")).lower()
            if kind in {"main", "entry", "export"}:
                score += 25
                reasons.append(f"function-kind:{kind}")
            calls = max(0, int(fn.get("call_count", 0) or 0))
            if calls:
                score += min(calls, 15)
                reasons.append(f"{calls} incoming call references")
            name_matches = sorted(term for term in terms if term in lname)
            if name_matches:
                score += min(40, 20 * len(name_matches))
                reasons.extend(f"name:{term}" for term in name_matches[:3])
            function_key = id(fn)
            evidence = local_evidence.get(function_key, [])
            if evidence:
                score += min(60, 30 * len(evidence))
                reasons.extend(evidence[:4])
            xref_count = local_xref_counts.get(function_key, 0)
            if xref_count:
                score += min(10, xref_count)
                reasons.append(f"{xref_count} local xrefs")
            targets.append({
                "name": name,
                "va": fn.get("va"),
                "addr": fn.get("addr"),
                "size": fn.get("size", 0),
                "score": score,
                "objective": objective,
                "objective_evidence": evidence,
                "reasons": reasons or ["baseline static coverage"],
            })

        targets.sort(key=lambda item: (-int(item["score"]), str(item["name"])))
        selected = targets[:12]
        matching_capabilities = [
            cap for cap in state.facts.get("capabilities", [])
            if any(term in str(cap.get("name", "")).lower() for term in profile["capabilities"])
        ]
        state.observations.append(
            f"Prioritized {len(selected)} functions for objective '{objective}' "
            f"using function-local evidence."
        )
        if matching_capabilities:
            state.observations.append(
                f"Objective context includes {len(matching_capabilities)} matching capability indicators; "
                "these are contextual signals, not attributed to individual functions."
            )
        state.unresolved_questions.extend(
            f"What {objective} behavior is implemented by {item['name']} @ {item['addr']}?"
            for item in selected[:5]
        )
        return {
            "analysis_objective": objective,
            "analysis_targets": selected,
            "objective_capabilities": matching_capabilities,
        }

    @staticmethod
    def _trace_register_dataflow(
        disassembly_lines: List[Dict[str, Any]], arch: str = "x64"
    ) -> Dict[str, Any]:
        """Build conservative linear-order register def-use chains from decoded instructions."""
        definitions: Dict[str, Dict[str, Any]] = {}
        chains: List[Dict[str, Any]] = []
        if str(arch).lower() not in {"x86", "i386", "x64", "amd64"}:
            return {
                "chains": [],
                "chain_count": 0,
                "limitations": ["Register tracking currently supports x86/x64 instruction listings only."],
            }
        transfer_ops = {"mov", "movzx", "movsx", "movsxd", "lea"}
        read_modify_write = {"add", "sub", "and", "or", "xor", "imul", "shl", "shr", "sar"}
        unary_write = {"inc", "dec", "neg", "not"}
        for ins in disassembly_lines:
            if not isinstance(ins, dict):
                continue
            mnemonic = str(ins.get("mnem", "")).lower()
            operands = [part.strip().lower() for part in str(ins.get("ops", "")).split(",") if part.strip()]
            address = str(ins.get("va", ""))
            if not operands:
                continue
            if mnemonic in transfer_ops and len(operands) >= 2:
                destination, sources = operands[0], operands[1:]
                reads = sources
            elif mnemonic in read_modify_write and len(operands) >= 2:
                destination, sources = operands[0], operands[1:]
                reads = [destination] + sources
            elif mnemonic in unary_write:
                destination = operands[0]
                reads = [destination]
            elif mnemonic == "pop":
                destination, reads = operands[0], []
            else:
                destination, reads = "", operands

            for operand in reads:
                # Only track plain GPR names. Memory operands and immediates are
                # intentionally excluded rather than guessed as register values.
                register = operand.replace("dword ptr ", "").replace("qword ptr ", "")
                if register.startswith("[") or register.startswith("0x") or register.isdigit():
                    continue
                if register in definitions:
                    origin = definitions[register]
                    chains.append({
                        "register": register,
                        "definition_va": origin["va"],
                        "use_va": address,
                        "definition_mnemonic": origin["mnemonic"],
                        "use_mnemonic": mnemonic,
                        "evidence": "register read after a prior linear-order definition",
                        "confidence": "heuristic",
                    })

            if destination and (destination in {
                "rax", "eax", "ax", "al", "rbx", "ebx", "bx", "bl",
                "rcx", "ecx", "cx", "cl", "rdx", "edx", "dx", "dl",
                "rsi", "esi", "si", "sil", "rdi", "edi", "di", "dil",
                "rbp", "ebp", "bp", "rsp", "esp", "sp",
                "r8", "r8d", "r9", "r9d", "r10", "r10d", "r11", "r11d",
                "r12", "r12d", "r13", "r13d", "r14", "r14d", "r15", "r15d",
            }):
                definitions[destination] = {"va": address, "mnemonic": mnemonic}

            if bool(ins.get("is_call")):
                # Calls may overwrite ABI volatile registers. Clear the union of
                # common x86-64 volatile registers to avoid carrying stale values.
                for register in ("rax", "eax", "rcx", "ecx", "rdx", "edx",
                                 "rsi", "esi", "rdi", "edi", "r8", "r9", "r10", "r11"):
                    definitions.pop(register, None)

        return {
            "chains": chains[:500],
            "chain_count": len(chains),
            "limitations": [
                "Linear disassembly order is not path-sensitive CFG dataflow.",
                "Register aliases and partial-register semantics are not fully normalized.",
                "Memory/stack values, flags, and interprocedural parameter flow are not modeled.",
                "A def-use chain is not proof of runtime value propagation.",
            ],
        }


    @staticmethod
    def _trace_cfg_register_dataflow(cfg_blocks, disassembly_lines, arch="x64", abi="sysv"):
        if str(arch).lower() not in {"x86", "x64", "amd64"}:
            return {"chains": [], "chain_count": 0, "reachable_blocks": 0,
                    "limitations": ["CFG register tracking currently supports x86/x64 only."]}
        if not cfg_blocks:
            return {"chains": [], "chain_count": 0, "reachable_blocks": 0,
                    "limitations": ["No CFG blocks were recovered."]}
        aliases = {
            "rax":"rax","eax":"rax","ax":"rax","al":"rax","ah":"rax",
            "rbx":"rbx","ebx":"rbx","bx":"rbx","bl":"rbx","bh":"rbx",
            "rcx":"rcx","ecx":"rcx","cx":"rcx","cl":"rcx","ch":"rcx",
            "rdx":"rdx","edx":"rdx","dx":"rdx","dl":"rdx","dh":"rdx",
            "rsi":"rsi","esi":"rsi","si":"rsi","sil":"rsi",
            "rdi":"rdi","edi":"rdi","di":"rdi","dil":"rdi",
            "rbp":"rbp","ebp":"rbp","bp":"rbp","bpl":"rbp",
            "rsp":"rsp","esp":"rsp","sp":"rsp","spl":"rsp"}
        for n in range(8,16):
            b=f"r{n}"; aliases.update({b:b,f"{b}d":b,f"{b}w":b,f"{b}b":b})
        pat=re.compile(r"(?<![A-Za-z0-9_])("+"|".join(sorted(aliases,key=len,reverse=True))+r")(?![A-Za-z0-9_])",re.I)
        transfer={"mov","movzx","movsx","movsxd","lea"}
        arithmetic={"add","sub","and","or","xor","imul","shl","shr","sar"}
        unary={"inc","dec","neg","not"}
        ab=str(abi or "sysv").lower()
        if ab in {"win64","windows","ms","ms64","windows_x64"}:
            args=["rcx","rdx","r8","r9"]; volatile={"rax","rcx","rdx","r8","r9","r10","r11"}; ab="win64"
        elif ab in {"sysv","sysv_amd64","amd64","linux_x64"}:
            args=["rdi","rsi","rdx","rcx","r8","r9"]
            volatile={"rax","rcx","rdx","rsi","rdi","r8","r9","r10","r11"}; ab="sysv"
        elif str(arch).lower() in {"x86","i386"}:
            args=[]; volatile={"rax","rcx","rdx"}; ab="x86-stack"
        else:
            args=[]
            volatile={"rax","rcx","rdx","rsi","rdi","r8","r9","r10","r11"}
            ab="unknown"
        def va(v):
            try: return int(str(v).strip(),16)
            except (TypeError,ValueError): return None
        ins=sorted([(va(x.get("va")),x) for x in disassembly_lines if isinstance(x,dict) and va(x.get("va")) is not None],key=lambda x:x[0])
        blocks=sorted([(va(b.get("addr")),b) for b in cfg_blocks if isinstance(b,dict) and va(b.get("addr")) is not None],key=lambda x:x[0])
        if not blocks:
            return {"chains":[],"chain_count":0,"reachable_blocks":0,"limitations":["CFG block addresses were not parseable."]}
        ids={a:str(b.get("addr")) for a,b in blocks}
        ins_by_va = {v: row for v, row in ins}
        b_ins={}
        for i,(a,b) in enumerate(blocks):
            z=blocks[i+1][0] if i+1<len(blocks) else None
            bid=str(b.get("addr"))
            embedded=b.get("insns")
            if isinstance(embedded,list) and embedded:
                members=[]
                for item in embedded:
                    if isinstance(item,dict):
                        address=va(item.get("va"))
                        if address is not None: members.append((address,ins_by_va.get(address,item)))
                b_ins[bid]=sorted({v:row for v,row in members}.items())
            else:
                b_ins[bid]=[(v,row) for v,row in ins if v>=a and (z is None or v<z)]
        succ={k:set() for k in b_ins}
        for _,b in blocks:
            k=str(b.get("addr"))
            for target in b.get("successors",[]) or []:
                t=va(target)
                if t in ids: succ[k].add(ids[t])
        explicit=[str(b.get("addr")) for _,b in blocks if b.get("is_entry") is True or b.get("entry") is True]
        first_cfg=cfg_blocks[0] if cfg_blocks and isinstance(cfg_blocks[0],dict) else blocks[0][1]
        zero_id=next((str(b.get("addr")) for _,b in blocks if b.get("id")==0),None)
        entry=explicit[0] if explicit else (zero_id or str(first_cfg.get("addr")))
        reachable=set(); q=[entry]
        while q:
            k=q.pop(0)
            if k in reachable: continue
            reachable.add(k); q.extend(sorted(succ[k]-reachable))
        pred={k:set() for k in reachable}
        for a in reachable:
            for b in succ[a]:
                if b in reachable: pred[b].add(a)
        def regs(text): return {aliases[x.lower()] for x in pat.findall(text)}
        def call(row): return bool(row.get("is_call")) or str(row.get("mnem","")).lower() in {"call","callq"}
        def effect(row):
            m=str(row.get("mnem","")).lower()
            ops=[x.strip().lower() for x in str(row.get("ops","")).split(",") if x.strip()]
            if call(row): return set(args), "rax"
            if not ops: return set(),None
            dm=pat.fullmatch(ops[0]); write=aliases[dm.group(1).lower()] if dm else None
            if m in transfer and len(ops)>=2:
                reads=set().union(*(regs(x) for x in ops[1:]))
                if not write: reads.update(regs(ops[0]))
                return reads,write
            if m in arithmetic and len(ops)>=2:
                reads=set().union(*(regs(x) for x in ops))
                if m in {"xor","sub"} and len(ops)==2:
                    l=pat.fullmatch(ops[0]); r=pat.fullmatch(ops[1])
                    if l and r and aliases[l.group(1).lower()]==aliases[r.group(1).lower()]:
                        reads.discard(aliases[l.group(1).lower()])
                return reads,write
            if m in unary: return regs(ops[0]),write
            if m=="pop": return (regs(ops[0]) if not write else set()),write
            return regs(" ".join(ops)),None
        Def=Tuple[str,str,str]
        def transfer_state(state,v,row):
            out=set(state); m=str(row.get("mnem","")).lower()
            if call(row):
                out={x for x in out if x[0] not in volatile}
                out.add(("rax",hex(v),"call_return")); return out
            _,w=effect(row)
            if w:
                out={x for x in out if x[0]!=w}; out.add((w,hex(v),m))
            return out
        entry_parameter_defs = {
            (reg, f"entry:parameter:{index}", "entry_parameter")
            for index, reg in enumerate(args)
        }
        may_in={k:set() for k in reachable}; may_out={k:set() for k in reachable}
        changed=True; iterations=0; limit=max(20,len(reachable)*4)
        while changed and iterations<limit:
            changed=False; iterations+=1
            for k in sorted(reachable,key=lambda x:va(x) or 0):
                incoming=set(entry_parameter_defs) if k == entry else set()
                for pr in pred[k]: incoming.update(may_out[pr])
                outgoing=set(incoming)
                for v,row in b_ins[k]: outgoing=transfer_state(outgoing,v,row)
                if incoming!=may_in[k] or outgoing!=may_out[k]:
                    may_in[k]=incoming; may_out[k]=outgoing; changed=True
        may_converged=not changed
        must_in={k:set() for k in reachable}; must_out={k:set() for k in reachable}
        must_changed=True; must_iterations=0
        while must_changed and must_iterations<limit:
            must_changed=False; must_iterations+=1
            for k in sorted(reachable,key=lambda x:va(x) or 0):
                ps=pred[k]
                if k==entry: incoming=set(entry_parameter_defs)
                elif not ps: incoming=set()
                else:
                    it=iter(sorted(ps)); incoming=set(must_out[next(it)])
                    for pr in it: incoming.intersection_update(must_out[pr])
                outgoing=set(incoming)
                for v,row in b_ins[k]: outgoing=transfer_state(outgoing,v,row)
                if incoming!=must_in[k] or outgoing!=must_out[k]:
                    must_in[k]=incoming; must_out[k]=outgoing; must_changed=True
        chains={}
        return_sites=[]
        for k in sorted(reachable,key=lambda x:va(x) or 0):
            ms=set(may_in[k]); ds=set(must_in[k])
            for v,row in b_ins[k]:
                reads,_=effect(row); m=str(row.get("mnem","")).lower()
                if row.get("is_return") is True or m in {"ret","retn","retq"}:
                    return_reg = "rax"
                    may_return = sorted(
                        ({"register": r, "definition_va": d, "definition_mnemonic": op}
                         for r, d, op in ms if r == return_reg),
                        key=lambda item: (item["definition_va"], item["definition_mnemonic"])
                    )
                    must_return = sorted(
                        ({"register": r, "definition_va": d, "definition_mnemonic": op}
                         for r, d, op in ds if r == return_reg),
                        key=lambda item: (item["definition_va"], item["definition_mnemonic"])
                    )
                    unique_must = (
                        len(must_return) == 1 and len(may_return) == 1
                        and must_return[0] == may_return[0]
                    )
                    return_sites.append({
                        "return_site_va": hex(v), "return_register": return_reg,
                        "may_definitions": may_return, "must_definitions": must_return,
                        "status": "must" if unique_must else (
                            "ambiguous" if may_return else "unresolved"
                        ),
                        "evidence": "CFG reaching-definition state immediately before a decoded return",
                        "evidence_level": "heuristic_cfg_reaching_definition",
                        "block": k,
                    })
                for reg in sorted(reads):
                    defs={x for x in ms if x[0]==reg}; must={x for x in ds if x[0]==reg}
                    for _,dva,dm in sorted(defs):
                        definite=(reg,dva,dm) in must
                        label="must_reach" if definite else ("ambiguous" if len(defs)>1 else "may_reach")
                        key=(reg,dva,hex(v),m)
                        chains[key]={"register":reg,"definition_va":dva,"use_va":hex(v),
                            "definition_mnemonic":dm,"use_mnemonic":m,"block":k,
                            "reachability":label,"classification":label,"may_reach":True,"must_reach":definite,
                            "evidence":"reaching definition propagated through recovered CFG states",
                            "confidence":"heuristic"}
                ms=transfer_state(ms,v,row); ds=transfer_state(ds,v,row)
        return {"chains":list(chains.values())[:1000],"chain_count":len(chains),
            "reachable_blocks":len(reachable),"iterations":iterations,
            "converged":may_converged and not must_changed,"must_analysis_iterations":must_iterations,
            "abi_assumption":ab,"argument_registers":args,"call_argument_registers":args,"call_return_register":"rax",
            "entry_parameter_registers": [
                {"index": index, "register": register}
                for index, register in enumerate(args)
            ],
            "return_sites": sorted(return_sites, key=lambda item: item["return_site_va"]),
            "limitations":[
                "CFG edges and block instruction ranges are inherited from the disassembler; incorrect boundaries affect results.",
                "Lowest-address block is the entry fallback unless the CFG marks an entry block.",
                "Register aliases are grouped by base; partial-width and zero-extension semantics are not precise.",
                "Stack and non-stack memory, flags, path predicates, and interprocedural callee summaries are not modeled.",
                "SysV AMD64 and Windows x64 argument registers are modeled; x86 stack arguments are not recovered.",
                "Call return definitions model ABI clobber/definition, not the semantic value returned by a callee.",
                "Must-analysis may under-approximate around loops; labels do not establish feasible runtime paths.",
                "Def-use chains are heuristic evidence, not proof of runtime value propagation or vulnerability."]}
    @staticmethod
    def _trace_cfg_stack_dataflow(
        cfg_blocks: List[Dict[str, Any]],
        disassembly_lines: List[Dict[str, Any]],
        arch: str = "x64",
    ) -> Dict[str, Any]:
        """Track conservative stack-slot reaching definitions over a recovered CFG."""
        if str(arch).lower() not in {"x86", "x64", "amd64", "i386"}:
            return {"chains": [], "chain_count": 0, "reachable_blocks": 0,
                    "limitations": ["Stack-slot tracking currently supports x86/x64 only."]}
        if not cfg_blocks:
            return {"chains": [], "chain_count": 0, "reachable_blocks": 0,
                    "limitations": ["No CFG blocks were recovered."]}

        def parse_va(value: Any) -> Optional[int]:
            try:
                return int(str(value).strip(), 16)
            except (TypeError, ValueError):
                return None

        stack_mem = re.compile(
            r"(?:(?:byte|word|dword|qword|xmmword)\s+ptr\s*)?\[\s*"
            r"(rbp|ebp|rsp|esp)\s*(?:([+-])\s*(0x[0-9a-f]+|[0-9]+))?\s*\]",
            re.IGNORECASE,
        )
        def slot_for(operand: str) -> Optional[str]:
            match = stack_mem.fullmatch(operand.strip().lower())
            if not match:
                return None
            base = "rbp" if match.group(1) in {"rbp", "ebp"} else "rsp"
            sign = match.group(2) or "+"
            raw = match.group(3) or "0"
            try:
                offset = int(raw, 16 if raw.startswith("0x") else 10)
            except ValueError:
                return None
            if sign == "-":
                offset = -offset
            return "{}:{:+#x}".format(base, offset)

        instructions = []
        for row in disassembly_lines:
            if isinstance(row, dict):
                va = parse_va(row.get("va"))
                if va is not None:
                    instructions.append((va, row))
        instructions.sort(key=lambda item: item[0])
        blocks = sorted(
            [(parse_va(block.get("addr")), block) for block in cfg_blocks
             if isinstance(block, dict) and parse_va(block.get("addr")) is not None],
            key=lambda item: item[0],
        )
        if not blocks:
            return {"chains": [], "chain_count": 0, "reachable_blocks": 0,
                    "limitations": ["CFG block addresses were not parseable."]}

        addr_to_id = {addr: str(block.get("addr")) for addr, block in blocks}
        instruction_by_va = {va: row for va, row in instructions}
        block_insns: Dict[str, List[Tuple[int, Dict[str, Any]]]] = {}
        for index, (start, block) in enumerate(blocks):
            end = blocks[index + 1][0] if index + 1 < len(blocks) else None
            block_id = str(block.get("addr"))
            embedded = block.get("insns")
            if isinstance(embedded, list) and embedded:
                members = []
                for item in embedded:
                    if isinstance(item, dict):
                        address = parse_va(item.get("va"))
                        if address is not None:
                            members.append((address, instruction_by_va.get(address, item)))
                block_insns[block_id] = sorted({va: row for va, row in members}.items())
            else:
                block_insns[block_id] = [
                    (va, row) for va, row in instructions
                    if va >= start and (end is None or va < end)
                ]

        successors: Dict[str, Set[str]] = {key: set() for key in block_insns}
        for _, block in blocks:
            source = str(block.get("addr"))
            for target in block.get("successors", []) or []:
                target_va = parse_va(target)
                if target_va in addr_to_id:
                    successors[source].add(addr_to_id[target_va])
        explicit_entries = [
            str(block.get("addr")) for _, block in blocks
            if block.get("is_entry") is True or block.get("entry") is True
        ]
        first_cfg = cfg_blocks[0] if cfg_blocks and isinstance(cfg_blocks[0], dict) else blocks[0][1]
        zero_id = next((str(block.get("addr")) for _, block in blocks if block.get("id") == 0), None)
        entry = explicit_entries[0] if explicit_entries else (zero_id or str(first_cfg.get("addr")))
        reachable: Set[str] = set()
        queue = [entry]
        while queue:
            current = queue.pop(0)
            if current in reachable:
                continue
            reachable.add(current)
            queue.extend(sorted(successors[current] - reachable))
        predecessors: Dict[str, Set[str]] = {key: set() for key in reachable}
        for source in reachable:
            for target in successors[source]:
                if target in reachable:
                    predecessors[target].add(source)

        def effects(row: Dict[str, Any]) -> Tuple[Set[str], Set[str]]:
            mnemonic = str(row.get("mnem", "")).lower()
            operands = [part.strip() for part in str(row.get("ops", "")).split(",") if part.strip()]
            if mnemonic == "lea" or not operands:
                return set(), set()
            slots = [slot_for(part) for part in operands]
            reads: Set[str] = set()
            writes: Set[str] = set()
            if slots and slots[0] and len(operands) > 1:
                if mnemonic in {"mov", "movzx", "movsx", "movsxd"}:
                    writes.add(slots[0])
                elif mnemonic in {"add", "sub", "and", "or", "xor", "inc", "dec", "neg", "not"}:
                    reads.add(slots[0])
                    writes.add(slots[0])
                else:
                    reads.add(slots[0])
            for slot in slots[1:]:
                if slot:
                    reads.add(slot)
            if mnemonic in {"cmp", "test"}:
                reads.update(slot for slot in slots if slot)
            return reads, writes

        Definition = Tuple[str, str, str]
        in_state: Dict[str, Set[Definition]] = {key: set() for key in reachable}
        out_state: Dict[str, Set[Definition]] = {key: set() for key in reachable}
        def transfer(block_id: str, incoming: Set[Definition]) -> Set[Definition]:
            state = set(incoming)
            for va, row in block_insns.get(block_id, []):
                _, writes = effects(row)
                for slot in writes:
                    state = {item for item in state if item[0] != slot}
                    state.add((slot, hex(va), str(row.get("mnem", "")).lower()))
            return state

        changed = True
        iterations = 0
        max_iterations = max(20, len(reachable) * 4)
        while changed and iterations < max_iterations:
            changed = False
            iterations += 1
            for block_id in sorted(reachable, key=lambda value: parse_va(value) or 0):
                incoming: Set[Definition] = set()
                for predecessor in predecessors[block_id]:
                    incoming.update(out_state[predecessor])
                outgoing = transfer(block_id, incoming)
                if incoming != in_state[block_id] or outgoing != out_state[block_id]:
                    in_state[block_id] = incoming
                    out_state[block_id] = outgoing
                    changed = True

        order = sorted(reachable, key=lambda value: parse_va(value) or 0)
        universe: Set[Definition] = set()
        for block_id in reachable:
            for va, row in block_insns.get(block_id, []):
                _, writes = effects(row)
                for slot in writes:
                    universe.add((slot, hex(va), str(row.get("mnem", "")).lower()))
        must_in: Dict[str, Set[Definition]] = {
            block_id: (set() if block_id == entry else set(universe))
            for block_id in reachable
        }
        must_out: Dict[str, Set[Definition]] = {block_id: set(universe) for block_id in reachable}
        must_changed = True
        must_iterations = 0
        while must_changed and must_iterations < max_iterations:
            must_changed = False
            must_iterations += 1
            for block_id in order:
                if block_id == entry:
                    incoming = set()
                else:
                    preds = predecessors[block_id]
                    incoming = set.intersection(*(must_out[p] for p in preds)) if preds else set()
                outgoing = transfer(block_id, incoming)
                if incoming != must_in[block_id] or outgoing != must_out[block_id]:
                    must_in[block_id] = incoming
                    must_out[block_id] = outgoing
                    must_changed = True

        chains: Dict[Tuple[str, str, str, str], Dict[str, Any]] = {}
        for block_id in order:
            state = set(in_state[block_id])
            definite_state = set(must_in[block_id])
            for va, row in block_insns.get(block_id, []):
                reads, writes = effects(row)
                mnemonic = str(row.get("mnem", "")).lower()
                for slot in reads:
                    matching = [item for item in state if item[0] == slot]
                    for defined_slot, definition_va, definition_mnemonic in matching:
                        key = (slot, definition_va, hex(va), mnemonic)
                        is_must = (defined_slot, definition_va, definition_mnemonic) in definite_state
                        classification = (
                            "must_reach" if is_must else
                            "ambiguous" if len(matching) > 1 else "may_reach"
                        )
                        chains[key] = {
                            "slot": slot, "definition_va": definition_va, "use_va": hex(va),
                            "definition_mnemonic": definition_mnemonic,
                            "use_mnemonic": mnemonic, "block": block_id,
                            "classification": classification, "may_reach": True,
                            "must_reach": is_must, "confidence": "heuristic",
                            "evidence": "stack-slot definition reaches a stack-slot read through CFG states",
                        }
                for slot in writes:
                    definition = (slot, hex(va), mnemonic)
                    state = {item for item in state if item[0] != slot}
                    state.add(definition)
                    definite_state = {item for item in definite_state if item[0] != slot}
                    definite_state.add(definition)

        return {
            "chains": list(chains.values())[:1000],
            "chain_count": len(chains),
            "reachable_blocks": len(reachable),
            "iterations": iterations,
            "must_iterations": must_iterations,
            "converged": not changed and not must_changed,
            "tracked_stack_bases": sorted({item["slot"].split(":", 1)[0] for item in chains.values()}),
            "limitations": [
                "Only constant-displacement RBP/EBP and RSP/ESP stack operands are tracked; indexed and indirect forms are excluded.",
                "RSP-relative offsets are syntactic offsets and are not normalized across push/pop, calls, alignment, or dynamic stack adjustments.",
                "Implicit stack effects of push, pop, call, ret, and string instructions are not modeled.",
                "Memory outside recognized stack slots, object sizes, aliasing, and interprocedural stack arguments are not modeled.",
                "CFG join unions are may-analysis; observations are heuristic and do not prove runtime value flow or a vulnerability.",
            ],
        }

    @staticmethod
    def _classify_call_sites(
        disassembly_lines: List[Dict[str, Any]],
        cfg_blocks: Optional[List[Dict[str, Any]]] = None,
        executable_ranges: Optional[List[Tuple[int, int, int]]] = None,
        function_starts: Optional[Set[int]] = None,
        got_symbols: Optional[Dict[int, str]] = None,
        binary_data: Optional[bytes] = None,
        load_segments: Optional[List[Tuple[int, int, int]]] = None,
        relocation_info: Optional[Dict[int, Dict[str, Any]]] = None,
        read_range: Optional[Callable[[int, int], bytes]] = None,
        binary_size: Optional[int] = None,
    ) -> Dict[str, Any]:
        rows = [r for r in disassembly_lines if isinstance(r, dict)]
        def va(value):
            try:
                return int(str(value).strip(), 16)
            except (TypeError, ValueError):
                return None
        aliases = {"rax":"rax","eax":"rax","ax":"rax","al":"rax",
                   "rbx":"rbx","ebx":"rbx","bx":"rbx","bl":"rbx",
                   "rcx":"rcx","ecx":"rcx","cx":"rcx","cl":"rcx",
                   "rdx":"rdx","edx":"rdx","dx":"rdx","dl":"rdx",
                   "rsi":"rsi","esi":"rsi","si":"rsi","rdi":"rdi","edi":"rdi","di":"rdi",
                   "rbp":"rbp","ebp":"rbp","rsp":"rsp","esp":"rsp"}
        for n in range(8, 16):
            aliases.update({f"r{n}":f"r{n}", f"r{n}d":f"r{n}",
                            f"r{n}w":f"r{n}", f"r{n}b":f"r{n}"})
        reg_re = re.compile(r"^%?([a-z][a-z0-9]*)$", re.I)
        imm_re = re.compile(r"^(?:\$)?(?:0x[0-9a-f]+|[0-9]+)$", re.I)
        lookup = {va(r.get("va")): r for r in rows if va(r.get("va")) is not None}
        groups = []
        for block in cfg_blocks or []:
            if not isinstance(block, dict):
                continue
            embedded = block.get("insns")
            group = []
            if isinstance(embedded, list) and embedded:
                group = [lookup[va(x.get("va"))] for x in embedded
                         if isinstance(x, dict) and va(x.get("va")) in lookup]
            if not group:
                start = va(block.get("addr"))
                if start is not None:
                    group = [r for r in rows if va(r.get("va")) is not None and va(r.get("va")) >= start]
            groups.append(sorted(group, key=lambda r: va(r.get("va")) or 0))
        if not groups:
            groups = [sorted(rows, key=lambda r: va(r.get("va")) or 0)]
        resolved = {}
        calls = {"call", "callq", "bl", "blr"}
        stack_re = re.compile(
            r"(?:(?:byte|word|dword|qword|xmmword)\s+ptr\s*)?\[\s*"
            r"(rbp|ebp|rsp|esp)\s*(?:([+-])\s*(0x[0-9a-f]+|[0-9]+))?\s*\]",
            re.I,
        )
        def stack_key(text, rsp_delta):
            match = stack_re.fullmatch(text.strip().lower())
            if not match:
                return None
            base = "rbp" if match.group(1) in {"rbp", "ebp"} else "rsp"
            raw = match.group(3) or "0"
            try:
                offset = int(raw, 16 if raw.startswith("0x") else 10)
            except ValueError:
                return None
            if match.group(2) == "-":
                offset = -offset
            if base == "rsp":
                if rsp_delta is None:
                    return None
                offset += rsp_delta
            return f"{base}:{offset:+#x}"

        def immediate_value(text):
            if not imm_re.fullmatch(text.strip().lower()):
                return None
            try:
                return hex(int(text.strip().lower().lstrip("$"), 0))
            except ValueError:
                return None

        for group in groups:
            constants = {}
            stack_values = {}
            rsp_delta = 0
            for row in group:
                mnemonic = str(row.get("mnem", "")).lower()
                operand = str(row.get("ops", "")).strip()
                is_call = bool(row.get("is_call")) or mnemonic in calls
                if is_call:
                    token = operand.lower().replace("*", "").strip().split()
                    match = reg_re.fullmatch(token[-1]) if token else None
                    if match and match.group(1) in aliases:
                        value = constants.get(aliases[match.group(1)])
                        if value is not None:
                            resolved[str(row.get("va"))] = value

                parts = [x.strip().lower() for x in operand.split(",")]
                dest_reg_match = reg_re.fullmatch(parts[0]) if parts else None
                dest_reg = aliases.get(dest_reg_match.group(1)) if dest_reg_match else None
                dest_slot = stack_key(parts[0], rsp_delta) if parts else None
                source_reg_match = reg_re.fullmatch(parts[1]) if len(parts) == 2 else None
                source_reg = aliases.get(source_reg_match.group(1)) if source_reg_match else None
                source_slot = stack_key(parts[1], rsp_delta) if len(parts) == 2 else None
                source_value = (immediate_value(parts[1]) if len(parts) == 2 else None)
                if source_reg:
                    source_value = constants.get(source_reg)
                elif source_slot:
                    source_value = stack_values.get(source_slot)

                if mnemonic == "mov" and len(parts) == 2 and dest_slot:
                    if source_value is None:
                        stack_values.pop(dest_slot, None)
                    else:
                        stack_values[dest_slot] = source_value
                elif mnemonic == "mov" and len(parts) == 2 and dest_reg:
                    if source_value is None:
                        constants.pop(dest_reg, None)
                    else:
                        constants[dest_reg] = source_value
                else:
                    if dest_reg:
                        constants.pop(dest_reg, None)
                    if dest_slot:
                        stack_values.pop(dest_slot, None)

                # Normalize RSP-relative slots to the entry-RSP coordinate.
                # Apply stack-pointer effects after evaluating this instruction's operands.
                if mnemonic in {"sub", "add"} and len(parts) == 2:
                    adjust_match = reg_re.fullmatch(parts[0])
                    adjust_reg = aliases.get(adjust_match.group(1)) if adjust_match else None
                    amount = immediate_value(parts[1])
                    if adjust_reg == "rsp" and amount is not None:
                        delta = int(amount, 16)
                        rsp_delta += -delta if mnemonic == "sub" else delta
                elif mnemonic == "push":
                    rsp_delta = None if rsp_delta is None else rsp_delta - 8
                elif mnemonic == "pop":
                    rsp_delta = None if rsp_delta is None else rsp_delta + 8
                elif dest_reg == "rsp":
                    rsp_delta = None
                    stack_values.clear()

                if is_call:
                    for reg in ("rax","rcx","rdx","rsi","rdi","r8","r9","r10","r11"):
                        constants.pop(reg, None)
        sites = []
        for row in rows:
            mnemonic = str(row.get("mnem", "")).lower()
            if not (row.get("is_call") or mnemonic in calls):
                continue
            operand = str(row.get("ops", "")).strip()
            direct = re.fullmatch(r"(?:[a-zA-Z_.$][\w.$@+-]*\s*)?\(?((?:0x)?[0-9a-fA-F]{4,})\)?", operand)
            target = None
            got_slot_va = None
            got_symbol = None
            rip_mem = re.search(r"\[\s*rip\s*([+-])\s*(0x[0-9a-fA-F]+|[0-9]+)\s*\]", operand, re.I)
            absolute_mem = re.search(r"\[\s*(0x[0-9a-fA-F]+)\s*\]", operand, re.I)
            if got_symbols and absolute_mem:
                try:
                    got_slot_va = int(absolute_mem.group(1), 16)
                    got_symbol = got_symbols.get(got_slot_va)
                except (TypeError, ValueError):
                    got_slot_va = None
                    got_symbol = None
            if rip_mem and got_symbol is None:
                try:
                    instruction_va = int(str(row.get("va")), 16)
                    byte_text = str(row.get("bytes", ""))
                    instruction_size = len(re.sub(r"[^0-9a-fA-F]", "", byte_text)) // 2
                    displacement = int(rip_mem.group(2), 0)
                    if rip_mem.group(1) == "-":
                        displacement = -displacement
                    if instruction_size > 0:
                        got_slot_va = instruction_va + instruction_size + displacement
                        got_symbol = (got_symbols or {}).get(got_slot_va)
                except (TypeError, ValueError):
                    got_slot_va = None
                    got_symbol = None
            relocation = (relocation_info or {}).get(got_slot_va) if got_slot_va is not None else None
            relocation_type = relocation.get("type") if isinstance(relocation, dict) else None
            relocation_kind = None
            relocation_supported = True
            if relocation_type is not None:
                relocation_kind = {
                    1: "R_X86_64_64",
                    6: "R_X86_64_GLOB_DAT",
                    7: "R_X86_64_JUMP_SLOT",
                    8: "R_X86_64_RELATIVE",
                    37: "R_X86_64_IRELATIVE",
                }.get(int(relocation_type), f"R_X86_64_UNKNOWN_{relocation_type}")
                relocation_supported = int(relocation_type) in {1, 6, 7}
                if int(relocation_type) in {8, 37}:
                    got_symbol = None
            pointer_target = None
            if ((relocation is None or relocation_supported) and got_symbol is None
                    and got_slot_va is not None
                    and (binary_data is not None or read_range is not None)
                    and load_segments is not None):
                for segment in load_segments:
                    if not isinstance(segment, (tuple, list)) or len(segment) != 3:
                        continue
                    seg_va, seg_end, seg_offset = (int(segment[0]), int(segment[1]), int(segment[2]))
                    if seg_va <= got_slot_va and got_slot_va + 8 <= seg_end:
                        file_offset = seg_offset + (got_slot_va - seg_va)
                        image_size = (
                            binary_size if binary_size is not None
                            else len(binary_data) if binary_data is not None else None
                        )
                        if image_size is not None and 0 <= file_offset and file_offset + 8 <= image_size:
                            pointer_bytes = (
                                read_range(file_offset, 8) if read_range is not None
                                else binary_data[file_offset:file_offset + 8]
                            )
                            if isinstance(pointer_bytes, (bytes, bytearray, memoryview)) and len(pointer_bytes) == 8:
                                pointer_value = int.from_bytes(pointer_bytes, "little", signed=False)
                                if pointer_value:
                                    pointer_target = pointer_value
                        break
            if direct and "[" not in operand and "*" not in operand:
                try:
                    target = hex(int(direct.group(1), 16))
                except ValueError:
                    pass
            if target:
                status, confidence = "direct_address", "high"
            elif relocation_type == 8:
                status, confidence = "relocation_relative_base_dependent", "none"
            elif relocation_type == 37:
                status, confidence = "relocation_ifunc_runtime_resolver", "none"
            elif relocation is not None and not relocation_supported:
                status, confidence = "relocation_type_unsupported", "none"
            elif got_symbol and relocation_type in {None, 1, 6, 7}:
                status, confidence = "relocation_resolved_got_symbol", "high"
            elif pointer_target is not None:
                target = hex(pointer_target)
                status, confidence = "file_backed_pointer_target_unvalidated", "medium"
            elif str(row.get("va")) in resolved:
                target = resolved[str(row.get("va"))]
                status, confidence = "constant_register_target_unvalidated", "medium"
            elif "[" in operand or operand.startswith("*") or operand.lower() in aliases:
                status, confidence = "unresolved_indirect", "none"
            elif operand:
                status, confidence = "symbolic_operand_unresolved", "low"
            else:
                status, confidence = "missing_operand", "none"
            validation = None
            target_kind = None
            if (target is not None and executable_ranges is not None
                    and status in {"constant_register_target_unvalidated",
                                    "file_backed_pointer_target_unvalidated"}):
                try:
                    target_int = int(str(target), 16)
                except (TypeError, ValueError):
                    target_int = -1
                executable = any(
                    isinstance(item, (tuple, list)) and len(item) == 3
                    and int(item[2]) <= target_int < int(item[2]) + int(item[1])
                    for item in executable_ranges
                )
                if not executable:
                    status, confidence = "non_executable_or_unmapped_target", "none"
                    validation = "rejected_not_in_executable_range"
                    target_kind = "invalid"
                elif function_starts is not None and target_int in function_starts:
                    status, confidence = "validated_function_entry", "high"
                    validation = "inside_executable_range_and_matches_recovered_function_start"
                    target_kind = "function_entry"
                else:
                    status, confidence = "executable_address_not_verified_function_entry", "medium"
                    validation = "inside_executable_range_but_not_a_known_function_start"
                    target_kind = "executable_code_address"
            elif target is not None and status == "constant_register_target_unvalidated":
                validation = "not_checked_against_executable_mapping"
            sites.append({"va": row.get("va"), "operand": operand, "resolution": status,
                          "target_va": target, "confidence": confidence,
                          "target_validation": validation, "target_kind": target_kind,
                          "got_slot_va": hex(got_slot_va) if got_slot_va is not None else None,
                          "symbol": got_symbol,
                          "pointer_source": "file_backed_image" if pointer_target is not None else None,
                          "relocation_type": relocation_type,
                          "relocation_kind": relocation_kind,
                          "relocation_format": relocation.get("relocation_format") if isinstance(relocation, dict) else None,
                          "relocation_addend_kind": relocation.get("addend_kind") if isinstance(relocation, dict) else None,
                          "relocation_addend": relocation.get("addend") if isinstance(relocation, dict) else None})
        counts = {}
        for site in sites:
            counts[site["resolution"]] = counts.get(site["resolution"], 0) + 1
        return {"sites": sites, "site_count": len(sites), "resolution_counts": counts}

    @staticmethod
    def _deep_analyze_functions(state: AnalysisState) -> Dict[str, Any]:
        indexer = WholeBinaryFunctionIndexer(
            b"", state.facts["metadata"], cancel_check=state.check_cancelled,
            read_range=state.read_target_range, target_size=state.size,
        )
        got_slot_metadata = indexer.build_got_slot_metadata()
        analyses = []
        for target in state.facts.get("analysis_targets", [])[:12]:
            state.check_cancelled()
            try:
                bundle = indexer.analyze_function(
                    target_va=target.get("va"), cancel_check=state.check_cancelled
                )
                memory_calls = AnalysisCommandRegistry._analyze_memory_api_call_sites(
                    bundle.disassembly_lines, bundle.arch,
                    str(state.facts.get("abi", "sysv"))
                )
                from reverse_forge.memory_dataflow import analyze_memory_dataflow
                memory_dataflow = analyze_memory_dataflow({
                    "name": bundle.name,
                    "arch": bundle.arch,
                    "instructions": bundle.disassembly_lines,
                    "cfg": bundle.cfg_blocks,
                    "got_slot_metadata": got_slot_metadata,
                }, cancel_check=state.check_cancelled)
                from reverse_forge.cfg_structure import analyze_cfg_structure
                cfg_structure = analyze_cfg_structure(
                    bundle.cfg_blocks, entry=bundle.va, cancel_check=state.check_cancelled
                )
                analyses.append({
                    "name": bundle.name, "va": bundle.va, "addr": bundle.addr,
                    "size": bundle.size, "arch": bundle.arch,
                    "binary_format": dict(indexer.elf_metadata),
                    "relocation_count": len(indexer.relocations),
                    "got_slot_metadata_status": got_slot_metadata.get("status"),
                    "got_slot_count": got_slot_metadata.get("summary", {}).get("slot_count", 0),
                    "got_binding_policy": got_slot_metadata.get("dynamic_linker", {}).get("binding_policy", "unknown"),
                    "got_bind_now": got_slot_metadata.get("dynamic_linker", {}).get("bind_now"),
                    "instruction_count": len(bundle.disassembly_lines),
                    "call_instructions": [
                        {
                            "va": row.get("va"),
                            "mnemonic": row.get("mnem"),
                            "operand": (
                                indexer.resolve_symbol_at_va(
                                    int(str(row.get("ops", "")).strip().split()[0], 16)
                                ) or row.get("ops")
                            ) if str(row.get("ops", "")).strip().split()
                                and re.fullmatch(r"(?:0x)?[0-9a-fA-F]+", str(row.get("ops", "")).strip().split()[0])
                            else row.get("ops"),
                        }
                        for row in bundle.disassembly_lines
                        if isinstance(row, dict) and str(row.get("mnem", "")).lower() in {"call", "callq"}
                    ],
                    "cfg_blocks": len(bundle.cfg_blocks),
                    "cfg": [{"addr": b.get("addr"), "successors": list(b.get("successors", []) or []),
                             "insns": list(b.get("insns", []) or [])}
                            for b in bundle.cfg_blocks if isinstance(b, dict)],
                    "cfg_structure": cfg_structure,
                    "instructions": [{"va": r.get("va"), "size": r.get("size"), "mnem": r.get("mnem"),
                                      "ops": r.get("ops"), "relocations": list(r.get("relocations", []) or []),
                                      "branch_target": r.get("branch_target"), "is_branch": r.get("is_branch"),
                                      "is_call": r.get("is_call"), "is_return": r.get("is_return")}
                                     for r in bundle.disassembly_lines if isinstance(r, dict)],
                    "register_dataflow": AnalysisCommandRegistry._trace_register_dataflow(
                        bundle.disassembly_lines, bundle.arch
                    ),
                    "abi": state.facts.get("abi"),
                    "cfg_register_dataflow": AnalysisCommandRegistry._trace_cfg_register_dataflow(
                        bundle.cfg_blocks, bundle.disassembly_lines, bundle.arch,
                        str(state.facts.get("abi") or "sysv")
                    ),
                    "cfg_stack_dataflow": AnalysisCommandRegistry._trace_cfg_stack_dataflow(
                        bundle.cfg_blocks, bundle.disassembly_lines, bundle.arch
                    ),
                    "memory_api_call_sites": memory_calls,
                    "memory_dataflow": memory_dataflow,
                    "object_capacity_correlation": AnalysisCommandRegistry._correlate_object_capacity(
                        bundle.disassembly_lines, bundle.arch,
                        str(state.facts.get("abi", "sysv")), memory_calls
                    ),
                    "call_site_analysis": AnalysisCommandRegistry._classify_call_sites(
                        bundle.disassembly_lines, bundle.cfg_blocks,
                        executable_ranges=indexer.executable_ranges,
                        function_starts=(
                            set(indexer.function_symbol_vas)
                            | set(indexer.discovered_function_starts)
                        ),
                        got_symbols=indexer.got_symbols,
                        binary_data=None,
                        load_segments=indexer.segments,
                        relocation_info=indexer.relocations,
                        read_range=state.read_target_range,
                        binary_size=state.size,
                    ),
                    "called_functions": bundle.called_functions,
                    "referenced_strings": bundle.referenced_strings,
                    "boundary_source": bundle.boundary_source,
                    "boundary_confidence": bundle.boundary_confidence,
                    "decompiled_c": bundle.decompiled_c,
                    "pcode_ssa_text": bundle.pcode_ssa_text,
                    "rizin_esil_text": bundle.rizin_esil_text,
                    "angr_vex_text": bundle.angr_vex_text,
                })
            except AnalysisCancelled:
                raise
            except Exception as exc:
                analyses.append({
                    "name": target.get("name"), "va": target.get("va"),
                    "status": "FAILED", "error": str(exc),
                })
        state.observations.append(f"Deep-analyzed {len(analyses)} prioritized functions.")
        return {"function_analyses": analyses}

    @staticmethod
    def _split_assembly_operands(value: str) -> List[str]:
        """Split operands on top-level commas, preserving bracketed ARM/MIPS syntax."""
        result: List[str] = []
        start = 0
        depth = 0
        for index, char in enumerate(str(value or "")):
            if char in "[(":
                depth += 1
            elif char in "])":
                depth = max(0, depth - 1)
            elif char == "," and depth == 0:
                part = str(value)[start:index].strip()
                if part:
                    result.append(part)
                start = index + 1
        tail = str(value or "")[start:].strip()
        if tail:
            result.append(tail)
        return result

    @staticmethod
    def _analyze_value_sets(state: AnalysisState) -> Dict[str, Any]:
        """Run bounded x64 VSA over recovered instruction streams.

        VSA output is a candidate-evidence source only. It does not rewrite
        recovered CFG blocks, call edges, function boundaries, or planner facts.
        """
        from reverse_forge.datalog_vsa_engine import DatalogVSAEngine

        def parse_va(value: Any) -> Optional[int]:
            if value is None:
                return None
            if isinstance(value, int):
                return value
            token = str(value).strip()
            try:
                return int(token, 0)
            except ValueError:
                try:
                    return int(token, 16)
                except ValueError:
                    return None

        analyses = [
            item for item in state.facts.get("function_analyses", [])
            if isinstance(item, dict) and item.get("status") != "FAILED"
        ][:12]
        memory_table: Dict[int, int] = {}
        memory_table_metadata: Dict[str, Any] = {
            "status": "unavailable",
            "reason": "target_binary_not_read",
        }
        try:
            from pathlib import Path
            target_file = Path(state.target_path).expanduser()
            if target_file.is_file():
                max_vsa_target_bytes = 512 * 1024 * 1024
                if target_file.stat().st_size > max_vsa_target_bytes:
                    memory_table_metadata = {
                        "status": "unavailable",
                        "reason": "target_exceeds_memory_image_input_budget",
                        "max_target_bytes": max_vsa_target_bytes,
                    }
                else:
                    # The indexer parses ELF structures and eligible immutable
                    # pointer slots through the verified snapshot range reader.
                    # It needs the target address-space size, not a whole-file mmap.
                    magic = state.read_target_range(0, min(4, state.size))
                    if magic == bytes((127, 69, 76, 70)):
                        indexer = WholeBinaryFunctionIndexer(
                            b"", state.facts.get("metadata", {}) or {},
                            cancel_check=state.check_cancelled,
                            read_range=state.read_target_range,
                            target_size=state.size,
                        )
                        memory_table, memory_table_metadata = indexer.build_immutable_memory_table(cancel_check=state.check_cancelled)
                    else:
                        memory_table_metadata = {
                            "status": "not_applicable",
                            "reason": "immutable_table_extraction_currently_elf64_x86_64_only",
                        }
        except (AnalysisCancelled, ResourceBudgetExceeded):
            # Cancellation and resource exhaustion are command-level terminal
            # states. Do not disguise them as an optional memory-image failure.
            raise
        except Exception as exc:
            memory_table = {}
            memory_table_metadata = {
                "status": "failed_closed",
                "reason": f"immutable_memory_image_error:{type(exc).__name__}",
            }

        executable_sections = []
        for section in (state.facts.get("metadata", {}) or {}).get("sections", []) or []:
            if not isinstance(section, dict) or not section.get("executable"):
                continue
            start = parse_va(section.get("virtual_address") or section.get("address"))
            raw_size = section.get("virtual_size") or section.get("raw_size") or section.get("size")
            try:
                size = int(raw_size) if raw_size is not None else 0
            except (TypeError, ValueError):
                size = 0
            if start is not None and size > 0:
                executable_sections.append((start, start + size, str(section.get("name") or "")))
        function_rows = []
        skipped = []
        total_instructions = 0
        max_per_function = 10000
        max_total = 50000

        for analysis in analyses:
            state.check_cancelled()
            name = str(analysis.get("name") or "unknown_function")
            raw_arch = str(analysis.get("arch") or "").strip().lower()
            if raw_arch not in {"x64", "x86_64", "amd64", "x86-64"}:
                skipped.append({
                    "function": name,
                    "reason": f"unsupported_or_unverified_architecture:{raw_arch or 'unknown'}",
                })
                continue
            raw_instructions = analysis.get("instructions", [])
            if not isinstance(raw_instructions, list) or not raw_instructions:
                skipped.append({"function": name, "reason": "no_recovered_instructions"})
                continue
            if len(raw_instructions) > max_per_function:
                skipped.append({"function": name, "reason": "per_function_instruction_budget_exceeded"})
                continue
            if total_instructions + len(raw_instructions) > max_total:
                skipped.append({"function": name, "reason": "total_instruction_budget_exceeded"})
                continue

            instructions = []
            instruction_by_va = {}
            for row in raw_instructions:
                state.check_cancelled()
                if not isinstance(row, dict):
                    continue
                va = parse_va(row.get("va"))
                mnemonic = str(row.get("mnem") or "").strip().lower()
                operands = str(row.get("ops") or "").strip()
                if va is None or not mnemonic:
                    continue
                instructions.append((va, mnemonic, operands))
                instruction_by_va[va] = {
                    "va": hex(va),
                    "mnemonic": mnemonic,
                    "operands": operands,
                }
            if not instructions:
                skipped.append({"function": name, "reason": "no_parseable_instructions"})
                continue

            try:
                engine = DatalogVSAEngine(arch="x64")
                cfg_blocks = analysis.get("cfg")
                if isinstance(cfg_blocks, list) and cfg_blocks:
                    report = engine.analyze_cfg_facts(
                        cfg_blocks,
                        entry_va=parse_va(analysis.get("va")),
                        initial_bounds=None,
                        memory_table=memory_table,
                        cancel_check=state.check_cancelled,
                        max_relation_facts=50000,
                        max_datalog_iterations=128,
                    )
                else:
                    report = engine.analyze_instruction_facts(
                        instructions,
                        initial_bounds=None,
                        memory_table=memory_table,
                        cancel_check=state.check_cancelled,
                        max_instructions=max_per_function,
                        max_relation_facts=50000,
                        max_datalog_iterations=128,
                    )
            except (AnalysisCancelled, ResourceBudgetExceeded):
                raise
            except Exception as exc:
                skipped.append({
                    "function": name,
                    "reason": f"vsa_execution_failed:{type(exc).__name__}",
                })
                continue

            function_rows.append({
                "name": name,
                "va": analysis.get("va"),
                "instruction_count": len(instructions),
                "instruction_by_va": instruction_by_va,
                "report": report,
                "cfg_analysis": report.cfg_analysis,
            })
            total_instructions += len(instructions)

        candidates = []
        unresolved = []
        summaries = []
        for item in function_rows:
            report = item["report"]
            target_map = report.indirect_call_targets or {}
            for source_va, targets in sorted(target_map.items()):
                source = item["instruction_by_va"].get(source_va, {})
                mnemonic = str(source.get("mnemonic") or "").lower()
                flow_kind = (
                    "indirect_call_candidate" if mnemonic in {"call", "callq"}
                    else "indirect_jump_candidate" if mnemonic in {"jmp", "ljmp"}
                    else "indirect_control_transfer_candidate"
                )
                for target_va in sorted(set(targets)):
                    section_match = next(
                        (name for start, end, name in executable_sections
                         if start <= target_va < end),
                        None,
                    )
                    if section_match is not None:
                        region_check = "inside_recovered_executable_section"
                    elif executable_sections:
                        region_check = "outside_recovered_executable_sections"
                    else:
                        region_check = "executable_section_map_unavailable"
                    candidates.append({
                        "candidate_id": f"{item['name']}:{hex(source_va)}:{hex(target_va)}",
                        "function": item["name"],
                        "function_va": item["va"],
                        "instruction_va": hex(source_va),
                        "mnemonic": mnemonic,
                        "operands": source.get("operands", ""),
                        "target_va": hex(target_va),
                        "target_value": target_va,
                        "target_region_check": region_check,
                        "executable_section": section_match,
                        "flow_kind": flow_kind,
                        "confidence": "heuristic",
                        "validation_status": "candidate_requires_code_range_and_control_flow_validation",
                        "authoritative_cfg_edge": False,
                        "provenance": "DatalogVSAEngine.indirect_call_targets",
                    })
            for source_va, rows in sorted((report.unresolved_indirect_targets or {}).items()):
                source = item["instruction_by_va"].get(source_va, {})
                for unresolved_item in rows:
                    unresolved.append({
                        "function": item["name"],
                        "function_va": item["va"],
                        "instruction_va": hex(source_va),
                        "mnemonic": source.get("mnemonic"),
                        **dict(unresolved_item),
                    })
            summaries.append({
                "function": item["name"],
                "function_va": item["va"],
                "instruction_count": item["instruction_count"],
                "resolved_transfer_count": len(target_map),
                "candidate_target_count": sum(len(values) for values in target_map.values()),
                "unresolved_transfer_count": len(report.unresolved_indirect_targets or {}),
                "register_value_set_count": len(report.register_value_sets),
                "points_to_register_count": len(report.points_to_facts),
                "datalog_iterations": report.datalog_iterations,
                "resource_metrics": dict(report.resource_metrics or {}),
                "cfg_analysis": dict(report.cfg_analysis or {}),
            })

        result = {
            "version": 1,
            "status": "analyzed" if function_rows else "not_supported",
            "engine": "DatalogVSAEngine",
            "analysis_mode": (
                "bounded_cfg_aware_x64_vsa_candidate_analysis"
                if any(item.get("cfg_analysis", {}).get("enabled") for item in function_rows)
                else "bounded_linear_x64_vsa_candidate_analysis"
            ),
            "function_count": len(function_rows),
            "cfg_function_count": sum(
                bool(item.get("cfg_analysis", {}).get("enabled")) for item in function_rows
            ),
            "immutable_memory_image": memory_table_metadata,
            "instruction_count": total_instructions,
            "candidate_count": len(candidates),
            "candidates": candidates[:1000],
            "unresolved_transfer_count": len(unresolved),
            "unresolved_transfers": unresolved[:1000],
            "function_summaries": summaries,
            "skipped_functions": skipped,
            "limits": {
                "max_functions": 12,
                "max_instructions_per_function": max_per_function,
                "max_total_instructions": max_total,
                "max_cfg_blocks_per_function": 512,
                "max_cfg_block_evaluations": 8192,
                "loop_widen_after_expanding_joins": 2,
                "max_targets_per_transfer": 64,
                "max_vsa_relation_facts_per_function": 50000,
                "max_vsa_datalog_iterations_per_function": 128,
                "max_candidates": 1000,
                "memory_table_supplied": bool(memory_table),
                "memory_table_entries": len(memory_table),
                "max_memory_image_bytes": 1024 * 1024,
                "max_memory_image_entries": 65536,
            },
            "limitations": [
                "The adapter currently supports x64 only; unsupported architectures are skipped rather than interpreted with x64 semantics.",
                "CFG mode performs bounded forward register-state joins with conservative loop widening; it does not evaluate branch predicates or prove path feasibility.",
                "Functions without recovered CFG blocks use the bounded linear fallback; malformed or over-budget CFGs are skipped rather than guessed.",
                "Immutable pointer-table extraction currently supports bounded ELF64 little-endian x86-64 allocated read-only and RELRO sections only; PE/Mach-O and 32-bit relative-offset jump tables remain unsupported.",
                "Only R_X86_64_RELATIVE, defined-symbol R_X86_64_64, and defined-symbol GLOB_DAT/JUMP_SLOT relocations are statically resolved; unknown, external, or runtime-dependent relocations remain unresolved.",
                "If the immutable memory-image scan exceeds its byte or slot budget, the partial table is discarded rather than used to emit incomplete target sets.",
                "Candidate targets require independent executable-range, function-boundary, and control-flow validation.",
                "Candidates are stored as heuristic evidence only and never mutate authoritative CFG blocks, recovered call edges, function boundaries, or execution policy.",
                "No target process is executed and no network access is performed.",
            ],
        }
        state.observations.append(
            f"VSA processed {len(function_rows)} x64 function(s), "
            f"emitting {len(candidates)} indirect-target candidate(s) and "
            f"{len(unresolved)} unresolved transfer(s)."
        )
        return {"value_set_analysis": result}

    @staticmethod
    def _validate_value_set_targets(state: AnalysisState) -> Dict[str, Any]:
        """Cross-check VSA targets against recovered static code structure.

        Structural matches improve triage but do not prove transfer feasibility and
        never create authoritative CFG or call-graph edges.
        """
        source = copy.deepcopy(state.facts.get("value_set_analysis", {}) or {})

        def parse_va(value: Any) -> Optional[int]:
            return AnalysisCommandRegistry._parse_address(value)

        function_entries: Dict[int, str] = {}
        block_entries: Dict[int, str] = {}
        instruction_addresses: Dict[int, str] = {}
        for function in state.facts.get("functions", []) or []:
            if not isinstance(function, dict):
                continue
            address = parse_va(function.get("va", function.get("addr", function.get("address"))))
            if address is not None:
                function_entries.setdefault(
                    address, str(function.get("name") or function.get("symbol") or "")
                )

        for analysis in state.facts.get("function_analyses", []) or []:
            if not isinstance(analysis, dict) or analysis.get("status") == "FAILED":
                continue
            function_name = str(analysis.get("name") or "unknown_function")
            entry = parse_va(analysis.get("va", analysis.get("addr")))
            if entry is not None:
                function_entries.setdefault(entry, function_name)
            for block in analysis.get("cfg", []) or []:
                if isinstance(block, dict):
                    address = parse_va(block.get("addr"))
                    if address is not None:
                        block_entries.setdefault(address, function_name)
            for instruction in analysis.get("instructions", []) or []:
                if isinstance(instruction, dict):
                    address = parse_va(instruction.get("va"))
                    if address is not None:
                        instruction_addresses.setdefault(address, function_name)

        executable_ranges = []
        for section in (state.facts.get("metadata", {}) or {}).get("sections", []) or []:
            if not isinstance(section, dict) or not section.get("executable"):
                continue
            start = parse_va(section.get("virtual_address") or section.get("address"))
            size = parse_va(
                section.get("virtual_size") or section.get("raw_size") or section.get("size")
            )
            if start is not None and size is not None and size > 0:
                executable_ranges.append((start, start + size, str(section.get("name") or "")))

        summary = {
            "matches_recovered_function_entry": 0,
            "matches_recovered_basic_block": 0,
            "matches_recovered_instruction": 0,
            "inside_executable_section_only": 0,
            "outside_or_unknown_executable_sections": 0,
        }
        candidates = []
        for candidate in source.get("candidates", []) or []:
            if not isinstance(candidate, dict):
                continue
            row = dict(candidate)
            target = parse_va(row.get("target_value", row.get("target_va")))
            section = next(
                ((start, end, name) for start, end, name in executable_ranges
                 if target is not None and start <= target < end),
                None,
            )
            matched_function = None
            if target is not None and target in function_entries:
                classification = "matches_recovered_function_entry"
                matched_function = function_entries[target]
            elif target is not None and target in block_entries:
                classification = "matches_recovered_basic_block"
                matched_function = block_entries[target]
            elif target is not None and target in instruction_addresses:
                classification = "matches_recovered_instruction"
                matched_function = instruction_addresses[target]
            elif section is not None:
                classification = "inside_executable_section_only"
            else:
                classification = "outside_or_unknown_executable_sections"
            summary[classification] += 1

            row["structural_validation"] = {
                "classification": classification,
                "matched_function": matched_function,
                "executable_section": section[2] if section else None,
                "inside_recovered_executable_section": section is not None,
                "matches_recovered_function_entry": classification == "matches_recovered_function_entry",
                "matches_recovered_basic_block": classification == "matches_recovered_basic_block",
                "matches_recovered_instruction": classification == "matches_recovered_instruction",
                "authoritative_cfg_edge": False,
            }
            row["target_region_check"] = (
                "inside_recovered_executable_section"
                if section else
                "outside_recovered_executable_sections" if executable_ranges else
                "executable_section_map_unavailable"
            )
            row["executable_section"] = section[2] if section else None
            row["validation_status"] = classification + "_still_non_authoritative"
            row["authoritative_cfg_edge"] = False
            candidates.append(row)

        result = {
            **source,
            "version": 1,
            "validation_mode": "static_recovered_structure_cross_check",
            "candidates": candidates[:1000],
            "candidate_count": len(candidates),
            "structural_validation_summary": summary,
            "limitations": list(source.get("limitations", [])) + [
                "Structural matches corroborate addresses only; they do not prove branch feasibility or runtime execution.",
                "No validation result promotes a VSA candidate into the authoritative CFG, call graph, or recovered function set.",
            ],
        }
        state.observations.append(
            f"Structurally checked {len(candidates)} VSA candidate(s): "
            f"{summary['matches_recovered_function_entry']} function-entry, "
            f"{summary['matches_recovered_basic_block']} block, "
            f"{summary['matches_recovered_instruction']} instruction match(es)."
        )
        return {"validated_value_set_analysis": result}

    @staticmethod
    def _analyze_taint_flows(state: AnalysisState) -> Dict[str, Any]:
        """Run bounded, heuristic UIL taint analysis over recovered function traces.

        The result is a review queue only: the current UIL tracker processes a
        linear instruction stream and is not path-sensitive or a proof of a
        feasible runtime flow.
        """
        from reverse_forge.fine_grain_taint_engine import FineGrainedTaintTracker
        from reverse_forge.unified_il_lifter import UnifiedILLifter

        analyses = [
            item for item in state.facts.get("function_analyses", [])
            if isinstance(item, dict) and item.get("status") != "FAILED"
        ][:12]
        streams: List[Dict[str, Any]] = []
        skipped: List[Dict[str, str]] = []
        total_instructions = 0
        max_per_function = 10000
        max_total = 50000

        for analysis in analyses:
            state.check_cancelled()
            name = str(analysis.get("name") or "unknown_function")
            arch_raw = str(analysis.get("arch") or "unknown").lower()
            if arch_raw in {"x86_64", "amd64", "x64"}:
                arch, default_abi = "x64", "amd64"
            elif arch_raw in {"arm64", "aarch64"}:
                arch, default_abi = "arm64", "arm64"
            elif arch_raw in {"mips", "mips32", "mips64"}:
                arch, default_abi = "mips", "mips"
            else:
                skipped.append({"function": name, "reason": f"unsupported_or_unmodeled_architecture:{arch_raw}"})
                continue

            abi_value = str(state.facts.get("abi") or analysis.get("abi") or default_abi).lower()
            if arch == "x64":
                calling_convention = "win64" if abi_value in {
                    "win64", "windows", "windows_x64", "ms", "ms64"
                } else "amd64"
            else:
                calling_convention = default_abi

            raw_instructions = analysis.get("instructions", [])
            if not isinstance(raw_instructions, list) or not raw_instructions:
                skipped.append({"function": name, "reason": "no_recovered_instructions"})
                continue
            if len(raw_instructions) > max_per_function or total_instructions + len(raw_instructions) > max_total:
                skipped.append({"function": name, "reason": "instruction_budget_exceeded"})
                continue

            resolved_calls = {}
            for call in analysis.get("call_instructions", []) or []:
                if isinstance(call, dict) and call.get("va") is not None and call.get("operand"):
                    resolved_calls[str(call["va"]).lower()] = str(call["operand"])

            lifter = UnifiedILLifter(target_arch=arch)
            stream = []
            stream_by_va = {}
            for instruction in raw_instructions:
                state.check_cancelled()
                if not isinstance(instruction, dict):
                    continue
                mnemonic = str(instruction.get("mnem") or "").strip()
                if not mnemonic:
                    continue
                operands = AnalysisCommandRegistry._split_assembly_operands(
                    str(instruction.get("ops") or "")
                )
                if mnemonic.lower() in {"call", "callq", "bl", "blr", "jal", "jalr"}:
                    resolved = resolved_calls.get(str(instruction.get("va", "")).lower())
                    if resolved:
                        operands = [resolved]
                if not operands and mnemonic.lower() not in {"ret", "retn"}:
                    continue
                raw = f"{instruction.get('va', '')}: {mnemonic} {instruction.get('ops', '')}".strip()
                lifted = lifter.lift_instruction(mnemonic, operands, raw_text=raw)
                stream.append(lifted)
                if instruction.get("va") is not None:
                    stream_by_va[str(instruction["va"]).lower()] = lifted
            if not stream:
                skipped.append({"function": name, "reason": "no_liftable_instructions"})
                continue
            cfg_blocks = []
            for block in analysis.get("cfg", []) or []:
                if not isinstance(block, dict):
                    continue
                block_instructions = []
                for instruction in block.get("insns", []) or []:
                    if not isinstance(instruction, dict):
                        continue
                    lifted = stream_by_va.get(str(instruction.get("va", "")).lower())
                    if lifted is not None:
                        block_instructions.append(lifted)
                cfg_blocks.append({
                    "addr": block.get("addr"),
                    "successors": list(block.get("successors", []) or []),
                    "instructions": block_instructions,
                })
            streams.append({
                "name": name,
                "va": analysis.get("va"),
                "arch": arch,
                "calling_convention": calling_convention,
                "instructions": stream,
                "cfg_blocks": cfg_blocks,
                "instruction_count": len(stream),
            })
            total_instructions += len(stream)

        summaries: Dict[str, Any] = {}
        for _ in range(2):
            updated = {}
            for item in streams:
                state.check_cancelled()
                try:
                    summary = FineGrainedTaintTracker.compute_function_summary(
                        item["name"].lower(),
                        item["instructions"],
                        calling_convention=item["calling_convention"],
                        existing_summaries=summaries,
                    )
                    updated[item["name"].lower()] = summary
                except Exception as exc:
                    skipped.append({"function": item["name"],
                                    "reason": f"summary_failed:{type(exc).__name__}"})
            summaries = updated

        candidates = []
        cfg_execution = {}
        for item in streams:
            state.check_cancelled()
            try:
                tracker = FineGrainedTaintTracker(calling_convention=item["calling_convention"])
                if item["cfg_blocks"]:
                    cfg_result = tracker.analyze_uil_cfg(
                        item["cfg_blocks"], function_summaries=summaries
                    )
                    violations = cfg_result["violations"]
                    cfg_execution[item["name"]] = {
                        "converged": cfg_result["converged"],
                        "block_visits": cfg_result["block_visits"],
                        "block_count": cfg_result["block_count"],
                        "reason": cfg_result.get("reason"),
                    }
                else:
                    cfg_result = {"converged": True, "block_visits": 0,
                                  "block_count": 0, "reason": "linear_fallback"}
                    cfg_execution[item["name"]] = {
                        "converged": True, "block_visits": 0,
                        "block_count": 0, "reason": "linear_fallback",
                    }
                    violations = tracker.analyze_uil_stream(
                        item["instructions"], function_summaries=summaries
                    )
            except AnalysisCancelled:
                raise
            except Exception as exc:
                skipped.append({"function": item["name"],
                                "reason": f"taint_execution_failed:{type(exc).__name__}"})
                continue
            for index, violation in enumerate(violations):
                candidates.append({
                    "candidate_id": f"{item['name']}:{item.get('va')}:{index}",
                    "function": item["name"],
                    "function_va": item.get("va"),
                    "architecture": item["arch"],
                    "sink": violation.sink_name,
                    "violation_type": violation.violation_type,
                    "cwe_id": violation.cwe_id,
                    "trigger_instruction": violation.trigger_instruction,
                    "tainted_operand": violation.tainted_operand,
                    "taint_source": violation.taint_source,
                    "taint_tag": violation.taint_tag_name,
                    "confidence": "heuristic",
                    "validation_status": "candidate_requires_path_feasibility_manual_validation",
                    "analysis_mode": "cfg_may_analysis" if item["cfg_blocks"] else "linear_fallback",
                    "trace": list(violation.trace_log)[-40:],
                })

        cfg_telemetry = [
            {"function": item["name"], "cfg_available": bool(item["cfg_blocks"]),
             **cfg_execution.get(item["name"], {})}
            for item in streams
        ]
        summary_rows = []
        for name, summary in sorted(summaries.items()):
            summary_rows.append({
                "function": name,
                "parameter_to_return_taint": sorted(summary.param_to_return_taint),
                "parameter_to_sink_violations": {
                    str(index): [list(row) for row in rows]
                    for index, rows in sorted(summary.param_to_sink_violations.items())
                },
            })

        result = {
            "version": 1,
            "status": "analyzed" if streams else "not_supported",
            "analysis_mode": "static_uil_cfg_may_analysis_with_must_pointer_alias_facts_and_linear_fallback",
            "cfg_function_count": sum(1 for item in cfg_telemetry if item["cfg_available"]),
            "cfg_telemetry": cfg_telemetry,
            "function_count": len(streams),
            "instruction_count": total_instructions,
            "candidate_count": len(candidates),
            "candidates": candidates[:500],
            "function_summaries": summary_rows,
            "skipped_functions": skipped,
            "limits": {
                "max_functions": 12,
                "max_instructions_per_function": max_per_function,
                "max_total_instructions": max_total,
                "max_cfg_block_visits_per_function": 4096,
                "summary_iterations": 2,
            },
            "limitations": [
                "CFG mode performs conservative may-taint joins; branch predicates and path feasibility are not modeled. Functions without usable recovered CFG use a linear fallback.",
                "Candidates are static review leads, not confirmed vulnerabilities or proof of feasible/exploitable input reachability.",
                "Source/sink coverage is limited to the tracker rule set and recovered direct call targets.",
                "Unknown, indirect, dynamically resolved, and unmodeled calls are not treated as safe.",
                "x86 32-bit stack calling conventions are not modeled by this adapter.",
                "No target process is executed and no network access is performed.",
            ],
        }
        state.observations.append(
            f"UIL taint analysis processed {len(streams)} function(s), "
            f"producing {len(candidates)} candidate flow(s)."
        )
        return {"taint_analysis": result}

    @staticmethod
    def _analyze_memory_api_call_sites(
        disassembly_lines: List[Dict[str, Any]],
        arch: str = "x64",
        abi: str = "sysv",
    ) -> Dict[str, Any]:
        """Collect conservative call-site argument evidence for memory APIs."""
        api_specs = {
            "memcpy": {"kind": "bounded_copy", "length_arg": 2},
            "memmove": {"kind": "bounded_copy", "length_arg": 2},
            "memset": {"kind": "bounded_write", "length_arg": 2},
            "strncpy": {"kind": "bounded_string_copy", "length_arg": 2},
            "strncat": {"kind": "bounded_string_append", "length_arg": 2},
            "snprintf": {"kind": "bounded_format", "length_arg": 1},
            "vsnprintf": {"kind": "bounded_format", "length_arg": 1},
            "strcpy": {"kind": "unbounded_string_copy"},
            "strcat": {"kind": "unbounded_string_append"},
            "sprintf": {"kind": "unbounded_format"},
            "vsprintf": {"kind": "unbounded_format"},
            "gets": {"kind": "unbounded_input"},
        }
        if str(arch).lower() not in {"x86", "x64", "amd64", "i386"}:
            return {"call_sites": [], "call_site_count": 0,
                    "limitations": ["Memory API argument recovery currently supports x86/x64 only."]}

        def register_family(value: str) -> Optional[str]:
            name = value.strip().lower()
            aliases = {
                "rax": "rax", "eax": "rax", "ax": "rax", "al": "rax", "ah": "rax",
                "rbx": "rbx", "ebx": "rbx", "bx": "rbx", "bl": "rbx", "bh": "rbx",
                "rcx": "rcx", "ecx": "rcx", "cx": "rcx", "cl": "rcx", "ch": "rcx",
                "rdx": "rdx", "edx": "rdx", "dx": "rdx", "dl": "rdx", "dh": "rdx",
                "rsi": "rsi", "esi": "rsi", "si": "rsi", "sil": "rsi",
                "rdi": "rdi", "edi": "rdi", "di": "rdi", "dil": "rdi",
                "rbp": "rbp", "ebp": "rbp", "rsp": "rsp", "esp": "rsp",
            }
            if name in aliases:
                return aliases[name]
            match = re.fullmatch(r"(r(?:8|9|1[0-5]))[dwb]?", name)
            return match.group(1) if match else None

        def parse_integer(value: str) -> Optional[int]:
            raw = value.strip().lower()
            try:
                if re.fullmatch(r"-?0x[0-9a-f]+", raw):
                    return int(raw, 16)
                if re.fullmatch(r"-?[0-9]+", raw):
                    return int(raw, 10)
            except ValueError:
                return None
            return None

        rows = [row for row in disassembly_lines if isinstance(row, dict)]
        rows.sort(key=lambda row: int(str(row.get("va", "0")), 16)
                  if re.fullmatch(r"(?:0x)?[0-9a-fA-F]+", str(row.get("va", ""))) else 0)
        if str(arch).lower() in {"x86", "i386"}:
            arg_registers = []
        elif str(abi).lower() in {"win64", "windows", "ms"}:
            arg_registers = ["rcx", "rdx", "r8", "r9"]
        else:
            arg_registers = ["rdi", "rsi", "rdx", "rcx", "r8", "r9"]

        call_sites = []
        for index, row in enumerate(rows):
            mnemonic = str(row.get("mnem", "")).lower()
            if mnemonic not in {"call", "callq"}:
                continue
            target = str(row.get("ops", "")).strip()
            normalized = target.lower().split("@")[0].split("<")[-1].rstrip("> ")
            normalized = normalized.rsplit("!", 1)[-1]
            api = next((name for name in api_specs if normalized == name or normalized.endswith("!" + name)), None)
            if api is None:
                continue
            spec = api_specs[api]
            recovered = {}
            unresolved = []
            if arg_registers:
                found = set()
                for prior in reversed(rows[max(0, index - 16):index]):
                    prior_mnemonic = str(prior.get("mnem", "")).lower()
                    operands = [part.strip() for part in str(prior.get("ops", "")).split(",") if part.strip()]
                    if len(operands) < 2:
                        continue
                    family = register_family(operands[0])
                    if family not in arg_registers or family in found:
                        continue
                    value = operands[1]
                    immediate = parse_integer(value)
                    if immediate is not None:
                        recovered[family] = {"value": value, "constant": immediate, "definition_va": prior.get("va")}
                    elif prior_mnemonic == "lea" or "[" in value or register_family(value):
                        recovered[family] = {"value": value, "constant": None, "definition_va": prior.get("va")}
                    else:
                        continue
                    found.add(family)
            else:
                unresolved.append("x86 stack-passed arguments are not recovered by this phase")
            length = None
            if spec.get("length_arg") is not None and arg_registers:
                length_index = spec["length_arg"]
                if length_index < len(arg_registers):
                    length = recovered.get(arg_registers[length_index], {}).get("constant")
            call_sites.append({
                "api": api,
                "kind": spec["kind"],
                "call_va": row.get("va"),
                "target_operand": target,
                "abi_assumption": "win64" if str(abi).lower() in {"win64", "windows", "ms"} else "sysv",
                "argument_registers": arg_registers,
                "recovered_arguments": recovered,
                "constant_length": length,
                "length_argument_index": spec.get("length_arg"),
                "triage": (
                    "unbounded API: review destination capacity and input provenance"
                    if spec["kind"].startswith("unbounded") else
                    "constant length recovered; destination capacity is unknown"
                    if length is not None else
                    "API call observed; argument or capacity evidence incomplete"
                ),
                "confidence": "heuristic",
                "limitations": unresolved + [
                    "Backward argument scan is bounded and does not model clobbers, aliases, spills, interprocedural values, or all instruction semantics.",
                    "No destination object size or source provenance is inferred; this is triage evidence, not a bounds-violation finding.",
                ],
            })
        return {
            "call_sites": call_sites,
            "call_site_count": len(call_sites),
            "unbounded_api_count": sum(1 for item in call_sites if item["kind"].startswith("unbounded")),
            "constant_length_call_count": sum(1 for item in call_sites if item["constant_length"] is not None),
            "limitations": [
                "Argument recovery uses an explicit ABI assumption; select win64 for Windows x64 binaries.",
                "x86 stack arguments and non-x86 architectures are not analyzed.",
                "A constant copy length without destination capacity is not evidence of an overflow.",
            ],
        }

    @staticmethod
    def _correlate_object_capacity(
        disassembly_lines: List[Dict[str, Any]],
        arch: str = "x64",
        abi: str = "sysv",
        memory_api: Optional[Dict[str, Any]] = None,
    ) -> Dict[str, Any]:
        """Correlate conservative allocation-size evidence with memory API destinations."""
        if str(arch).lower() not in {"x64", "amd64"}:
            return {
                "allocations": [],
                "correlations": [],
                "correlation_count": 0,
                "limitations": ["Object-capacity correlation currently supports x64 only."],
            }

        def register_family(value: str) -> Optional[str]:
            name = value.strip().lower()
            aliases = {
                "rax": "rax", "eax": "rax", "ax": "rax",
                "rcx": "rcx", "ecx": "rcx", "cx": "rcx",
                "rdx": "rdx", "edx": "rdx", "dx": "rdx",
                "rsi": "rsi", "esi": "rsi", "si": "rsi",
                "rdi": "rdi", "edi": "rdi", "di": "rdi",
                "rbx": "rbx", "ebx": "rbx", "bx": "rbx",
                "rbp": "rbp", "ebp": "rbp", "rsp": "rsp", "esp": "rsp",
            }
            if name in aliases:
                return aliases[name]
            match = re.fullmatch(r"(r(?:8|9|1[0-5]))[dwb]?", name)
            return match.group(1) if match else None

        def parse_integer(value: str) -> Optional[int]:
            raw = value.strip().lower()
            try:
                if re.fullmatch(r"-?0x[0-9a-f]+", raw):
                    return int(raw, 16)
                if re.fullmatch(r"-?[0-9]+", raw):
                    return int(raw, 10)
            except ValueError:
                return None
            return None

        rows = [row for row in disassembly_lines if isinstance(row, dict)]
        rows.sort(
            key=lambda row: int(str(row.get("va", "0")), 16)
            if re.fullmatch(r"(?:0x)?[0-9a-fA-F]+", str(row.get("va", ""))) else 0
        )
        if str(abi).lower() in {"win64", "windows", "ms"}:
            allocation_registers = ["rcx", "rdx", "r8", "r9"]
            abi_name = "win64"
        else:
            allocation_registers = ["rdi", "rsi", "rdx", "rcx", "r8", "r9"]
            abi_name = "sysv"

        allocations: List[Dict[str, Any]] = []
        aliases: Dict[str, Dict[str, Any]] = {}
        for index, row in enumerate(rows):
            mnemonic = str(row.get("mnem", "")).lower()
            if mnemonic not in {"call", "callq"}:
                continue
            target = str(row.get("ops", "")).strip()
            normalized = target.lower().split("@")[0].split("<")[-1].rstrip("> ")
            normalized = normalized.rsplit("!", 1)[-1]
            if normalized not in {"malloc", "calloc"}:
                continue

            size = None
            size_expression = None
            if normalized == "malloc":
                if allocation_registers:
                    prior = None
                    for candidate in reversed(rows[max(0, index - 8):index]):
                        operands = [part.strip() for part in str(candidate.get("ops", "")).split(",") if part.strip()]
                        if len(operands) < 2:
                            continue
                        family = register_family(operands[0])
                        if family == allocation_registers[0]:
                            prior = candidate
                            break
                    if prior is not None:
                        size = parse_integer(str(prior.get("ops", "")).split(",", 1)[1])
                        size_expression = str(prior.get("ops", "")).split(",", 1)[1].strip()
            else:
                count = None
                element_size = None
                for candidate in reversed(rows[max(0, index - 8):index]):
                    operands = [part.strip() for part in str(candidate.get("ops", "")).split(",") if part.strip()]
                    if len(operands) < 2:
                        continue
                    family = register_family(operands[0])
                    if family == allocation_registers[0] and count is None:
                        count = parse_integer(operands[1])
                    elif family == allocation_registers[1] and element_size is None:
                        element_size = parse_integer(operands[1])
                if count is not None and element_size is not None:
                    size = count * element_size
                    size_expression = f"{count} * {element_size}"

            allocation = {
                "allocator": normalized,
                "call_va": row.get("va"),
                "abi_assumption": abi_name,
                "constant_size": size,
                "size_expression": size_expression,
                "capacity_confidence": "high" if size is not None else "unknown",
                "pointer_aliases": [],
                "limitations": [
                    "Only constant malloc/calloc sizes are modeled.",
                    "Alias recovery is same-function and limited to direct register moves from rax.",
                    "Allocator wrappers and interprocedural return-value flow are not inferred.",
                ],
            }
            allocations.append(allocation)

            for later in rows[index + 1:index + 17]:
                operands = [part.strip() for part in str(later.get("ops", "")).split(",") if part.strip()]
                if len(operands) < 2:
                    continue
                destination = register_family(operands[0])
                source = register_family(operands[1])
                if source == "rax" and destination is not None:
                    alias = {
                        "register": destination,
                        "definition_va": later.get("va"),
                        "source": "rax allocator return",
                    }
                    allocation["pointer_aliases"].append(alias)
                    aliases[destination] = {
                        "allocation": allocation,
                        "definition_va": later.get("va"),
                    }
                    break

        correlations: List[Dict[str, Any]] = []
        for site in (memory_api or {}).get("call_sites", []):
            if site.get("kind") not in {"bounded_copy", "bounded_write", "bounded_string_copy", "bounded_string_append"}:
                continue
            destination = (site.get("recovered_arguments", {}) or {}).get(
                "rdi" if abi_name == "sysv" else "rcx", {}
            )
            destination_value = str(destination.get("value", "")).strip()
            destination_register = register_family(destination_value)
            if destination_register is None or destination_register not in aliases:
                correlations.append({
                    "call_va": site.get("call_va"),
                    "api": site.get("api"),
                    "status": "UNKNOWN_CAPACITY",
                    "destination": destination_value or None,
                    "copy_length": site.get("constant_length"),
                    "capacity": None,
                    "triage": "destination capacity could not be proven from local allocation evidence",
                    "confidence": "low",
                })
                continue

            allocation = aliases[destination_register]["allocation"]
            capacity = allocation.get("constant_size")
            length = site.get("constant_length")
            if capacity is None:
                status = "UNKNOWN_CAPACITY"
                triage = "allocation identified but its capacity is not constant/recoverable"
            elif length is None:
                status = "UNKNOWN_LENGTH"
                triage = "destination capacity recovered; copy length is not constant"
            elif length <= capacity:
                status = "WITHIN_RECOVERED_CAPACITY"
                triage = "constant copy length is within recovered allocation capacity"
            else:
                status = "POTENTIAL_CAPACITY_MISMATCH"
                triage = "constant copy length exceeds recovered allocation capacity; manual validation required"

            correlations.append({
                "call_va": site.get("call_va"),
                "api": site.get("api"),
                "status": status,
                "destination": destination_value,
                "destination_register": destination_register,
                "allocator": allocation.get("allocator"),
                "allocation_va": allocation.get("call_va"),
                "capacity": capacity,
                "copy_length": length,
                "triage": triage,
                "confidence": "high" if status == "POTENTIAL_CAPACITY_MISMATCH" else "medium",
                "evidence": {
                    "allocation_size": allocation.get("size_expression"),
                    "pointer_alias_va": aliases[destination_register]["definition_va"],
                },
            })

        return {
            "allocations": allocations,
            "correlations": correlations,
            "correlation_count": len(correlations),
            "potential_capacity_mismatch_count": sum(
                1 for item in correlations if item["status"] == "POTENTIAL_CAPACITY_MISMATCH"
            ),
            "limitations": [
                "Stack-local object sizes are not inferred from frame size or pointer offsets.",
                "Only direct same-function malloc/calloc return-value aliases are correlated.",
                "A capacity mismatch is a static review lead, not proof of an exploitable overflow.",
                "Pointer arithmetic, field offsets, realloc, custom allocators, and interprocedural aliases remain unresolved.",
            ],
        }


    @staticmethod
    def _summarize_memory_effects(state: AnalysisState) -> Dict[str, Any]:
        from reverse_forge.interprocedural_memory_effects import (
            summarize_interprocedural_memory_effects,
        )

        result = summarize_interprocedural_memory_effects(
            state.facts.get("function_analyses", []) or [],
            validated_value_set_analysis=(
                state.facts.get("validated_value_set_analysis", {}) or {}
            ),
        )
        state.observations.append(
            "Built bounded interprocedural memory-effect summaries for "
            f"{result.get('function_count', 0)} recovered functions."
        )
        return {"interprocedural_memory_effects": result}

    @staticmethod
    def _build_evidence_graph(state: AnalysisState) -> Dict[str, Any]:
        """Normalize existing static observations into a deterministic evidence graph.

        The graph is a provenance layer, not a new taint or pointer-analysis engine.
        It intentionally consumes evidence already produced by earlier phases.
        """
        nodes: Dict[str, Dict[str, Any]] = {}
        edges: Dict[Tuple[str, str, str], Dict[str, Any]] = {}

        def add_node(node_id: str, node_type: str, label: str, **extra: Any) -> None:
            if node_id not in nodes:
                nodes[node_id] = {
                    "id": node_id,
                    "type": node_type,
                    "label": label,
                    **extra,
                }

        def add_edge(
            source: str,
            kind: str,
            target: str,
            evidence: str,
            confidence: str = "heuristic",
            provenance: Optional[Dict[str, Any]] = None,
        ) -> None:
            key = (source, kind, target)
            if key in edges:
                return
            edges[key] = {
                "source": source,
                "kind": kind,
                "target": target,
                "evidence": evidence,
                "confidence": confidence,
                "provenance": provenance or {},
            }

        def instruction_id(va: Any) -> str:
            return f"instruction:{str(va).strip().lower()}"

        analyses = [
            item for item in state.facts.get("function_analyses", [])
            if isinstance(item, dict) and item.get("status") != "FAILED"
        ]

        for analysis in sorted(analyses, key=lambda x: (str(x.get("name", "")), str(x.get("va", "")))):
            function_name = str(analysis.get("name", "")).strip()
            if not function_name:
                continue
            function_id = f"function:{function_name}"
            add_node(
                function_id,
                "function",
                function_name,
                va=analysis.get("va"),
                provenance={"source": "function_analyses", "function": function_name},
            )

            for chain_type, flow_key, source_kind, target_kind in (
                ("register", "register_dataflow", "instruction", "register"),
                ("cfg_register", "cfg_register_dataflow", "instruction", "register"),
                ("stack", "cfg_stack_dataflow", "instruction", "stack_slot"),
            ):
                flow = analysis.get(flow_key, {}) or {}
                for chain in flow.get("chains", []) or []:
                    definition_va = chain.get("definition_va")
                    use_va = chain.get("use_va")
                    if definition_va is None or use_va is None:
                        continue
                    def_id = instruction_id(definition_va)
                    use_id = instruction_id(use_va)
                    add_node(def_id, "instruction", str(definition_va), function=function_name)
                    add_node(use_id, "instruction", str(use_va), function=function_name)
                    add_edge(
                        function_id, "contains", def_id,
                        f"{chain_type} definition observed in function analysis",
                        chain.get("confidence", "heuristic"),
                        {"source": flow_key, "function": function_name},
                    )
                    add_edge(
                        function_id, "contains", use_id,
                        f"{chain_type} use observed in function analysis",
                        chain.get("confidence", "heuristic"),
                        {"source": flow_key, "function": function_name},
                    )
                    if chain_type in {"register", "cfg_register"}:
                        register = str(chain.get("register", "")).strip().lower()
                        if register:
                            register_id = f"register:{register}"
                            add_node(register_id, "register", register)
                            add_edge(
                                def_id, "defines", register_id,
                                "register definition observed",
                                chain.get("confidence", "heuristic"),
                                {"source": flow_key, "definition_va": definition_va},
                            )
                            add_edge(
                                register_id, "uses", use_id,
                                "register use observed",
                                chain.get("confidence", "heuristic"),
                                {"source": flow_key, "use_va": use_va},
                            )
                    else:
                        slot = str(chain.get("slot", "")).strip()
                        if slot:
                            slot_id = f"stack:{slot}"
                            add_node(slot_id, "stack_slot", slot)
                            add_edge(
                                def_id, "defines", slot_id,
                                "stack-slot definition observed",
                                chain.get("confidence", "heuristic"),
                                {"source": flow_key, "definition_va": definition_va},
                            )
                            add_edge(
                                slot_id, "uses", use_id,
                                "stack-slot use observed",
                                "heuristic",
                                {"source": flow_key, "use_va": use_va},
                            )

            memory = analysis.get("memory_api_call_sites", {}) or {}
            capacity = analysis.get("object_capacity_correlation", {}) or {}

            for site in memory.get("call_sites", []) or []:
                call_va = site.get("call_va")
                if call_va is None:
                    continue
                call_id = instruction_id(call_va)
                add_node(call_id, "instruction", str(call_va), function=function_name)
                add_edge(
                    function_id, "contains", call_id,
                    "memory API call-site evidence",
                    site.get("confidence", "heuristic"),
                    {"source": "memory_api_call_sites", "call_va": call_va},
                )
                api = str(site.get("api", "")).strip()
                if api:
                    api_id = f"api:{api.lower()}"
                    add_node(api_id, "api", api)
                    add_edge(
                        call_id, "calls", api_id,
                        "decoded memory API call target",
                        site.get("confidence", "heuristic"),
                        {"source": "memory_api_call_sites", "call_va": call_va},
                    )

            for allocation in capacity.get("allocations", []) or []:
                allocation_va = allocation.get("call_va")
                if allocation_va is None:
                    continue
                object_id = f"object:{function_name}:{allocation_va}"
                allocator = str(allocation.get("allocator", "allocator")).strip()
                add_node(
                    object_id,
                    "object",
                    f"{allocator}@{allocation_va}",
                    capacity=allocation.get("constant_size"),
                    capacity_expression=allocation.get("size_expression"),
                    function=function_name,
                    provenance={
                        "source": "object_capacity_correlation",
                        "allocation_va": allocation_va,
                    },
                )
                allocation_instruction = instruction_id(allocation_va)
                add_node(
                    allocation_instruction, "instruction", str(allocation_va),
                    function=function_name,
                )
                add_edge(
                    function_id, "contains", allocation_instruction,
                    "allocator call-site evidence",
                    allocation.get("capacity_confidence", "heuristic"),
                    {"source": "object_capacity_correlation"},
                )
                add_edge(
                    allocation_instruction, "allocates", object_id,
                    "allocator return represents recovered object capacity",
                    allocation.get("capacity_confidence", "heuristic"),
                    {"source": "object_capacity_correlation"},
                )
                for alias in allocation.get("pointer_aliases", []) or []:
                    register = str(alias.get("register", "")).strip().lower()
                    definition_va = alias.get("definition_va")
                    if register and definition_va is not None:
                        register_id = f"register:{register}"
                        alias_instruction = instruction_id(definition_va)
                        add_node(alias_instruction, "instruction", str(definition_va), function=function_name)
                        add_node(register_id, "register", register)
                        add_edge(
                            alias_instruction, "defines", register_id,
                            "allocator return alias observed",
                            "heuristic",
                            {"source": "object_capacity_correlation", "definition_va": definition_va},
                        )
                        add_edge(
                            register_id, "aliases", object_id,
                            "register aliases recovered allocator object",
                            "heuristic",
                            {"source": "object_capacity_correlation", "allocation_va": allocation_va},
                        )

            for correlation in capacity.get("correlations", []) or []:
                call_va = correlation.get("call_va")
                allocation_va = correlation.get("allocation_va")
                if call_va is None or allocation_va is None:
                    continue
                object_id = f"object:{function_name}:{allocation_va}"
                if object_id in nodes:
                    add_edge(
                        object_id, "passes_to", instruction_id(call_va),
                        f"{correlation.get('status', 'UNKNOWN')} destination correlation",
                        correlation.get("confidence", "heuristic"),
                        {"source": "object_capacity_correlation", "call_va": call_va},
                    )

            for callee in analysis.get("called_functions", []) or []:
                name = str(callee).strip()
                if not name:
                    continue
                callee_id = f"function:{name}"
                add_node(callee_id, "function", name, provenance={"source": "called_functions"})
                add_edge(
                    function_id, "calls", callee_id,
                    "decoded function call target",
                    "heuristic",
                    {"source": "called_functions", "caller": function_name},
                )

            for string_ref in analysis.get("referenced_strings", []) or []:
                if not isinstance(string_ref, dict) or not string_ref.get("value"):
                    continue
                value = str(string_ref.get("value"))[:240]
                string_va = string_ref.get("va")
                string_id = f"string:{string_va}:{value}"
                add_node(
                    string_id, "string", value,
                    va=string_va,
                    provenance={"source": "referenced_strings", "function": function_name},
                )
                add_edge(
                    function_id, "references", string_id,
                    "RIP-relative string reference",
                    "heuristic",
                    {"source": "referenced_strings", "va": string_va},
                )

        memory_effects = state.facts.get("interprocedural_memory_effects", {}) or {}
        for summary in memory_effects.get("functions", []) or []:
            if not isinstance(summary, dict):
                continue
            function_name = str(summary.get("name") or "").strip()
            if not function_name:
                continue
            function_id = f"function:{function_name}"
            add_node(function_id, "function", function_name, va=summary.get("va"))
            for effect_key, edge_kind in (
                ("may_global_reads", "may_read_global"),
                ("may_global_writes", "may_write_global"),
            ):
                direct_key = (
                    "direct_global_reads"
                    if effect_key == "may_global_reads"
                    else "direct_global_writes"
                )
                direct_ranges = {
                    (row.get("start_va"), row.get("end_va_exclusive"))
                    for row in summary.get(direct_key, []) or []
                    if isinstance(row, dict)
                }
                for memory_range in summary.get(effect_key, []) or []:
                    if not isinstance(memory_range, dict):
                        continue
                    start_va = memory_range.get("start_va")
                    end_va = memory_range.get("end_va_exclusive")
                    if start_va is None or end_va is None:
                        continue
                    memory_id = f"global_memory:{str(start_va).lower()}:{str(end_va).lower()}"
                    add_node(
                        memory_id,
                        "global_memory_range",
                        f"global[{start_va}..{end_va})",
                        start_va=start_va,
                        end_va_exclusive=end_va,
                        size_bytes=memory_range.get("size_bytes"),
                    )
                    direct = (start_va, end_va) in direct_ranges
                    add_edge(
                        function_id,
                        edge_kind,
                        memory_id,
                        "direct or transitively propagated static may-memory effect",
                        "heuristic",
                        {
                            "source": "interprocedural_memory_effects",
                            "direct_effect": direct,
                            "evidence_sites": memory_range.get("evidence_sites", []),
                            "evidence_site_count": memory_range.get("evidence_site_count", 0),
                        },
                    )
            if summary.get("unknown_memory_access_count") or summary.get("unknown_callee_effects"):
                unknown_id = f"unknown_memory_effect:{function_name}"
                add_node(
                    unknown_id,
                    "unknown_memory_effect",
                    f"unknown memory effects for {function_name}",
                    unknown_memory_access_count=summary.get("unknown_memory_access_count", 0),
                    unknown_callee_effects=summary.get("unknown_callee_effects", False),
                )
                add_edge(
                    function_id,
                    "may_affect_unknown_memory",
                    unknown_id,
                    "unresolved memory accesses or callees retain unknown side effects",
                    "heuristic",
                    {"source": "interprocedural_memory_effects"},
                )

        for call_edge in memory_effects.get("call_graph", []) or []:
            if not isinstance(call_edge, dict):
                continue
            caller = str(call_edge.get("caller") or "").strip()
            callee = str(call_edge.get("callee") or "").strip()
            if not caller or not callee:
                continue
            caller_id = f"function:{caller}"
            callee_id = f"function:{callee}"
            add_node(caller_id, "function", caller)
            add_node(callee_id, "function", callee)
            add_edge(
                caller_id,
                "summarized_direct_call",
                callee_id,
                "direct call-site evidence used for may-effect propagation",
                "heuristic",
                {"source": "interprocedural_memory_effects", "authoritative": False},
            )

        value_sets = (state.facts.get("validated_value_set_analysis") or state.facts.get("value_set_analysis", {}) or {})
        for index, candidate in enumerate(value_sets.get("candidates", []) or []):
            if not isinstance(candidate, dict):
                continue
            function_name = str(candidate.get("function") or "unknown_function")
            source_va = candidate.get("instruction_va")
            target_va = candidate.get("target_va")
            if source_va is None or target_va is None:
                continue
            source_id = instruction_id(source_va)
            target_id = f"code_location_candidate:{str(target_va).strip().lower()}"
            function_id = f"function:{function_name}"
            add_node(function_id, "function", function_name)
            add_node(source_id, "instruction", str(source_va), function=function_name)
            add_node(
                target_id,
                "code_location_candidate",
                str(target_va),
                va=target_va,
                confidence="heuristic",
                validation_status=candidate.get("validation_status"),
                structural_validation=candidate.get("structural_validation", {}),
                target_region_check=candidate.get("target_region_check"),
                executable_section=candidate.get("executable_section"),
                provenance={
                    "source": "value_set_analysis",
                    "candidate_id": candidate.get("candidate_id"),
                },
            )
            add_edge(
                function_id, "contains", source_id,
                "indirect control-transfer instruction observed in function analysis",
                "heuristic",
                {"source": "value_set_analysis", "function": function_name},
            )
            add_edge(
                source_id, "candidate_indirect_target", target_id,
                "VSA-derived abstract target requiring independent validation",
                "heuristic",
                {
                    "source": "value_set_analysis",
                    "candidate_id": candidate.get("candidate_id"),
                    "flow_kind": candidate.get("flow_kind"),
                    "authoritative_cfg_edge": False,
                    "validation_status": candidate.get("validation_status"),
                },
            )

        taint = state.facts.get("taint_analysis", {}) or {}
        for index, candidate in enumerate(taint.get("candidates", []) or []):
            if not isinstance(candidate, dict):
                continue
            function_name = str(candidate.get("function") or "unknown_function")
            candidate_id = f"taint_candidate:{function_name}:{candidate.get('function_va')}:{index}"
            source_name = str(candidate.get("taint_source") or "unknown_source")
            source_id = f"taint_source:{source_name}"
            sink_name = str(candidate.get("sink") or "unknown_sink")
            sink_id = f"api:{sink_name.lower()}"
            add_node(source_id, "taint_source", source_name,
                     provenance={"source": "taint_analysis", "function": function_name})
            add_node(candidate_id, "taint_candidate",
                     f"{candidate.get('cwe_id', 'CWE-UNKNOWN')} candidate: {sink_name}",
                     function=function_name, confidence="heuristic",
                     validation_status=candidate.get("validation_status"),
                     provenance={"source": "taint_analysis", "candidate_id": candidate.get("candidate_id")})
            add_node(sink_id, "api", sink_name,
                     provenance={"source": "taint_analysis"})
            add_edge(source_id, "candidate_tainted_flow", candidate_id,
                     "linear UIL taint propagation candidate", "heuristic",
                     {"source": "taint_analysis", "taint_tag": candidate.get("taint_tag")})
            add_edge(candidate_id, "candidate_sink", sink_id,
                     str(candidate.get("violation_type") or "taint sink candidate"),
                     "heuristic",
                     {"source": "taint_analysis", "cwe_id": candidate.get("cwe_id"),
                      "trigger_instruction": candidate.get("trigger_instruction")})
            function_id = f"function:{function_name}"
            add_node(function_id, "function", function_name,
                     provenance={"source": "function_analyses", "function": function_name})
            add_edge(function_id, "contains_candidate", candidate_id,
                     "heuristic taint candidate belongs to recovered function", "heuristic",
                     {"source": "taint_analysis"})

        for xref in state.facts.get("xrefs", []) or []:
            if not isinstance(xref, dict):
                continue
            source = xref.get("source_va", xref.get("from_va", xref.get("va")))
            target = xref.get("target_va", xref.get("to_va", xref.get("target")))
            if source is None or target is None:
                continue
            source_id = instruction_id(source)
            target_id = instruction_id(target)
            add_node(source_id, "instruction", str(source))
            add_node(target_id, "instruction", str(target))
            kind = str(xref.get("kind", "xref")).strip().lower()
            add_edge(
                source_id, f"xref:{kind}", target_id,
                "static cross-reference evidence",
                str(xref.get("confidence", "heuristic")),
                {"source": "xrefs", "xref": xref},
            )

        node_list = sorted(nodes.values(), key=lambda n: (n["type"], n["id"]))
        edge_list = sorted(edges.values(), key=lambda e: (e["source"], e["kind"], e["target"]))
        node_counts: Dict[str, int] = {}
        for node in node_list:
            node_counts[node["type"]] = node_counts.get(node["type"], 0) + 1

        graph = {
            "version": 1,
            "node_count": len(node_list),
            "edge_count": len(edge_list),
            "node_counts": node_counts,
            "nodes": node_list,
            "edges": edge_list,
            "limitations": [
                "Taint candidates are linear UIL heuristics; the graph does not establish path feasibility or runtime exploitability.",
                "VSA-derived indirect targets remain heuristic candidate edges, not validated CFG/call edges; broader pointer aliasing and runtime execution are not inferred.",
                "Multiple observations of the same graph relation are deduplicated while preserving the first deterministic provenance record.",
            ],
        }
        state.observations.append(
            f"Built static evidence graph with {len(node_list)} node(s) and {len(edge_list)} edge(s)."
        )
        return {"evidence_graph": graph}


    @staticmethod
    def _query_evidence_graph(state: AnalysisState) -> Dict[str, Any]:
        """Run bounded, deterministic queries over the normalized evidence graph.

        Queries are deliberately conservative: they traverse only explicit graph
        edges already produced by earlier static analysis phases.
        """
        graph = state.facts.get("evidence_graph", {}) or {}
        nodes = {node.get("id"): node for node in graph.get("nodes", []) if node.get("id")}
        adjacency: Dict[str, List[Dict[str, Any]]] = {}
        for edge in graph.get("edges", []) or []:
            source = edge.get("source")
            if source:
                adjacency.setdefault(source, []).append(edge)
        for edges in adjacency.values():
            edges.sort(key=lambda e: (str(e.get("kind", "")), str(e.get("target", ""))))

        def bounded_paths(
            starts: List[str],
            target_types: Set[str],
            allowed_kinds: Set[str],
            max_depth: int = 6,
        ) -> List[Dict[str, Any]]:
            results: List[Dict[str, Any]] = []
            seen_paths: Set[Tuple[str, ...]] = set()
            for start in sorted(starts):
                queue: List[Tuple[str, List[str], List[Dict[str, Any]]]] = [(start, [start], [])]
                while queue:
                    current, path, path_edges = queue.pop(0)
                    if len(path_edges) >= max_depth:
                        continue
                    for edge in adjacency.get(current, []):
                        if edge.get("kind") not in allowed_kinds:
                            continue
                        target = edge.get("target")
                        if not target or target in path:
                            continue
                        next_path = path + [target]
                        next_edges = path_edges + [edge]
                        target_type = nodes.get(target, {}).get("type")
                        if target_type in target_types:
                            key = tuple(next_path)
                            if key not in seen_paths:
                                seen_paths.add(key)
                                results.append({
                                    "path": next_path,
                                    "edges": next_edges,
                                    "confidence": min(
                                        (str(item.get("confidence", "heuristic")) for item in next_edges),
                                        key=lambda value: {"high": 0, "medium": 1, "heuristic": 2, "low": 3, "unknown": 4}.get(value, 5),
                                        default="unknown",
                                    ),
                                })
                            continue
                        queue.append((target, next_path, next_edges))
            return sorted(results, key=lambda item: tuple(item["path"]))

        object_starts = sorted(
            node_id for node_id, node in nodes.items() if node.get("type") == "object"
        )
        alias_paths = bounded_paths(
            object_starts,
            {"object"},
            {"aliases", "passes_to"},
            max_depth=4,
        )
        object_api_paths = bounded_paths(
            object_starts,
            {"api"},
            {"aliases", "passes_to", "calls"},
            max_depth=6,
        )

        taint_candidates = sorted(
            [node for node in nodes.values() if node.get("type") == "taint_candidate"],
            key=lambda node: str(node.get("id", "")),
        )
        indirect_target_candidates = []
        for edge in graph.get("edges", []) or []:
            if edge.get("kind") != "candidate_indirect_target":
                continue
            source = nodes.get(edge.get("source"), {}) or {}
            target = nodes.get(edge.get("target"), {}) or {}
            indirect_target_candidates.append({
                "id": (edge.get("provenance", {}) or {}).get("candidate_id"),
                "function": source.get("function"),
                "instruction_id": edge.get("source"),
                "instruction_va": source.get("label"),
                "target_id": edge.get("target"),
                "target_va": target.get("va"),
                "target_region_check": target.get("target_region_check"),
                "executable_section": target.get("executable_section"),
                "structural_validation": target.get("structural_validation", {}),
                "flow_kind": (edge.get("provenance", {}) or {}).get("flow_kind"),
                "confidence": edge.get("confidence", "heuristic"),
                "validation_status": (edge.get("provenance", {}) or {}).get("validation_status"),
            })
        indirect_target_candidates.sort(
            key=lambda item: (
                str(item.get("function") or ""),
                str(item.get("instruction_va") or ""),
                str(item.get("target_va") or ""),
            )
        )
        result = {
            "version": 1,
            "object_api_paths": object_api_paths,
            "alias_chains": alias_paths,
            "taint_candidates": [
                {"id": item.get("id"), "label": item.get("label"),
                 "function": item.get("function"),
                 "validation_status": item.get("validation_status")}
                for item in taint_candidates[:500]
            ],
            "indirect_target_candidates": indirect_target_candidates[:500],
            "summary": {
                "object_api_paths": len(object_api_paths),
                "alias_chains": len(alias_paths),
                "taint_candidates": len(taint_candidates),
                "indirect_target_candidates": len(indirect_target_candidates),
            },
            "limitations": [
                "Queries traverse explicit graph edges only; they do not infer new pointer aliases or runtime taint.",
                "A path is an evidence relationship, not proof of runtime data flow or exploitability.",
                "Indirect target candidates are not validated function boundaries or authoritative control-flow edges.",
                "Traversal is bounded to keep results deterministic and prevent graph explosion.",
            ],
        }
        state.observations.append(
            f"Queried evidence graph: {len(object_api_paths)} object-to-API path(s), "
            f"{len(alias_paths)} alias chain(s), and "
            f"{len(indirect_target_candidates)} indirect-target candidate(s)."
        )
        return {"evidence_queries": result}

    @staticmethod
    def _prioritize_investigations(state: AnalysisState) -> Dict[str, Any]:
        """Rank bounded, evidence-backed investigation targets deterministically.

        This is a triage queue, not a vulnerability detector. Scores combine
        explicit query evidence, object-capacity observations, and VSA-derived
        indirect-transfer candidates. A candidate is not promoted to a verified
        call edge, function boundary, or vulnerability.
        """
        evidence_queries = state.facts.get("evidence_queries", {}) or {}
        analyses = state.facts.get("function_analyses", []) or []
        targets: List[Dict[str, Any]] = []

        api_weights = {
            "gets": 50,
            "strcpy": 50,
            "strcat": 50,
            "sprintf": 50,
            "vsprintf": 50,
            "memcpy": 35,
            "memmove": 35,
            "memset": 30,
            "strncpy": 25,
            "strncat": 25,
            "snprintf": 25,
            "vsnprintf": 25,
        }
        confidence_bonus = {"high": 20, "medium": 10, "heuristic": 5, "low": 2, "unknown": 0}
        status_bonus = {
            "POTENTIAL_CAPACITY_MISMATCH": 60,
            "UNKNOWN_CAPACITY": 15,
            "UNKNOWN_LENGTH": 15,
            "WITHIN_RECOVERED_CAPACITY": 0,
        }

        def add_target(
            kind: str,
            score: int,
            path: List[str],
            confidence: str,
            basis: List[str],
            metadata: Dict[str, Any],
        ) -> None:
            targets.append({
                "kind": kind,
                "score": max(0, int(score)),
                "path": list(path),
                "confidence": confidence,
                "basis": sorted(set(basis)),
                "metadata": metadata,
            })

        for item in evidence_queries.get("object_api_paths", []) or []:
            path = [str(x) for x in item.get("path", [])]
            if not path:
                continue
            api_name = str(path[-1]).split(":", 1)[-1].lower()
            confidence = str(item.get("confidence", "unknown")).lower()
            score = api_weights.get(api_name, 10) + confidence_bonus.get(confidence, 0)
            score -= max(0, len(path) - 3) * 2
            basis = [f"object→API path to {api_name}"]
            if api_name in api_weights:
                basis.append("API risk weight")
            add_target(
                "object_api_path",
                score,
                path,
                confidence,
                basis,
                {"api": api_name},
            )

        for candidate in evidence_queries.get("indirect_target_candidates", []) or []:
            function_name = str(candidate.get("function") or "unknown_function")
            source_va = candidate.get("instruction_va")
            target_va = candidate.get("target_va")
            if source_va is None or target_va is None:
                continue
            basis = [
                "VSA-derived indirect control-transfer candidate",
                "requires executable-range and function-boundary validation",
            ]
            structural = candidate.get("structural_validation", {}) or {}
            classification = str(structural.get("classification") or "")
            score = 12
            if classification == "matches_recovered_function_entry":
                basis.append("target matches a recovered function entry")
                score = 24
            elif classification == "matches_recovered_basic_block":
                basis.append("target matches a recovered basic-block entry")
                score = 21
            elif classification == "matches_recovered_instruction":
                basis.append("target matches a recovered instruction address")
                score = 18
            elif candidate.get("target_region_check") == "inside_recovered_executable_section":
                basis.append("target lies inside a recovered executable section")
                score = 15
            add_target(
                "indirect_control_flow_candidate",
                score,
                [
                    f"function:{function_name}",
                    f"instruction:{str(source_va).strip().lower()}",
                    f"code_location_candidate:{str(target_va).strip().lower()}",
                ],
                "heuristic",
                basis,
                {
                    "function": function_name,
                    "instruction_va": source_va,
                    "target_va": target_va,
                    "flow_kind": candidate.get("flow_kind"),
                    "target_region_check": candidate.get("target_region_check"),
                    "executable_section": candidate.get("executable_section"),
                    "candidate_id": candidate.get("id"),
                    "validation_status": candidate.get("validation_status"),
                    "structural_validation": structural,
                },
            )

        for analysis in analyses:
            function_name = str(analysis.get("name", "unknown"))
            for item in (analysis.get("object_capacity_correlation", {}) or {}).get("correlations", []) or []:
                status = str(item.get("status", "unknown"))
                confidence = str(item.get("heuristic_confidence", item.get("confidence", "unknown"))).lower()
                api_name = str(item.get("api", "unknown")).lower()
                call_va = item.get("call_va")
                score = status_bonus.get(status, 5) + api_weights.get(api_name, 10)
                score += confidence_bonus.get(confidence, 0)
                basis = [f"capacity status: {status}"]
                if api_name in api_weights:
                    basis.append("API risk weight")
                add_target(
                    "object_capacity",
                    score,
                    [f"function:{function_name}", f"call:{call_va}", f"api:{api_name}"],
                    confidence,
                    basis,
                    {
                        "function": function_name,
                        "call_va": call_va,
                        "api": api_name,
                        "status": status,
                        "capacity": item.get("capacity"),
                        "copy_length": item.get("copy_length"),
                        "triage": item.get("triage"),
                    },
                )

        deduped: Dict[Tuple[str, Tuple[str, ...]], Dict[str, Any]] = {}
        for target in targets:
            key = (target["kind"], tuple(target["path"]))
            existing = deduped.get(key)
            if existing is None or (
                target["score"],
                target["confidence"],
                tuple(target["basis"]),
            ) > (
                existing["score"],
                existing["confidence"],
                tuple(existing["basis"]),
            ):
                deduped[key] = target

        ranked = sorted(
            deduped.values(),
            key=lambda item: (-item["score"], item["kind"], tuple(item["path"])),
        )
        for index, item in enumerate(ranked, 1):
            item["rank"] = index

        result = {
            "version": 1,
            "targets": ranked[:50],
            "summary": {
                "candidate_count": len(deduped),
                "returned_count": min(len(ranked), 50),
            },
            "limitations": [
                "Scores are deterministic triage heuristics, not vulnerability severity.",
                "Targets reuse existing static evidence; no new pointer analysis or runtime taint is inferred.",
                "Capacity status and API weights should be reviewed with the underlying evidence before drawing conclusions.",
            ],
        }
        state.observations.append(
            f"Prioritized {len(ranked)} evidence-backed investigation target(s); "
            f"returned {len(result['targets'])}."
        )
        return {"investigation_targets": result}

    @staticmethod
    def _expand_investigation(state: AnalysisState) -> Dict[str, Any]:
        """Materialize the highest-ranked target as a bounded, provenance-rich packet.

        This step selects existing evidence only. It does not execute the binary,
        infer new data flow, or mutate the investigation queue.
        """
        queue = state.facts.get("investigation_targets", {}) or {}
        graph = state.facts.get("evidence_graph", {}) or {}
        targets = queue.get("targets", []) or []
        nodes = graph.get("nodes", []) or []
        edges = graph.get("edges", []) or []
        if not targets:
            focus = {
                "version": 1,
                "status": "NO_TARGETS",
                "selected_target": None,
                "nodes": [],
                "edges": [],
                "related_functions": [],
                "limitations": ["No ranked investigation targets were available."],
            }
            return {"investigation_focus": focus}

        requested_rank = state.investigation_target_rank
        if requested_rank is None:
            selected = targets[0]
        else:
            selected = next(
                (item for item in targets if item.get("rank") == requested_rank),
                None,
            )
            if selected is None:
                available_ranks = [
                    item.get("rank") for item in targets if isinstance(item, dict)
                ]
                return {"investigation_focus": {
                    "version": 1,
                    "status": "INVALID_SELECTION",
                    "selected_target": None,
                    "requested_rank": requested_rank,
                    "available_ranks": available_ranks,
                    "nodes": [],
                    "edges": [],
                    "related_functions": [],
                    "function_evidence": [],
                    "limitations": [
                        "The requested investigation rank is not present in the generated queue.",
                        "No fallback target was selected; rerun with an available rank or omit the selection."
                    ],
                }}
        selected_path = [str(value) for value in selected.get("path", [])]
        selected_ids = set(selected_path)
        metadata = selected.get("metadata", {}) or {}
        call_va = metadata.get("call_va")
        if call_va is not None:
            selected_ids.add(f"instruction:{str(call_va).strip().lower()}")
        function_name = metadata.get("function")
        if function_name:
            selected_ids.add(f"function:{function_name}")

        node_by_id = {
            str(node.get("id")): node
            for node in nodes
            if isinstance(node, dict) and node.get("id") is not None
        }
        matched_nodes = [
            node_by_id[node_id] for node_id in sorted(selected_ids)
            if node_id in node_by_id
        ]
        matched_functions = {
            str(node.get("function")) for node in matched_nodes if node.get("function")
        }
        if function_name:
            matched_functions.add(str(function_name))

        related_edges = []
        for edge in edges:
            if not isinstance(edge, dict):
                continue
            source, target = str(edge.get("source", "")), str(edge.get("target", ""))
            if source in selected_ids or target in selected_ids:
                related_edges.append(edge)
        related_edges = sorted(
            related_edges,
            key=lambda edge: (
                str(edge.get("source", "")),
                str(edge.get("kind", "")),
                str(edge.get("target", "")),
            ),
        )[:100]

        analyses = state.facts.get("function_analyses", []) or []
        related_analyses = [
            {
                "name": item.get("name"),
                "va": item.get("va", item.get("addr")),
                "status": item.get("status"),
                "memory_api_call_sites": item.get("memory_api_call_sites", {}),
                "object_capacity_correlation": item.get("object_capacity_correlation", {}),
            }
            for item in analyses
            if isinstance(item, dict) and str(item.get("name", "")) in matched_functions
        ][:10]

        focus = {
            "version": 1,
            "status": "RESOLVED" if matched_nodes or related_analyses else "PARTIAL",
            "selected_target": selected,
            "nodes": matched_nodes[:50],
            "edges": related_edges,
            "related_functions": sorted(matched_functions)[:10],
            "function_evidence": related_analyses,
            "limitations": [
                "Only existing graph nodes, edges, and function observations are included.",
                "Missing graph matches do not imply the absence of a relationship.",
                ("Selection uses the analyst-requested rank." if requested_rank is not None else "No analyst rank was supplied; the highest-ranked queue item was selected."),
                "This packet is static evidence for analyst review, not proof of runtime reachability or exploitability.",
            ],
        }
        state.observations.append(
            f"Expanded investigation target #{selected.get('rank', 1)} "
            f"into {len(matched_nodes)} node(s) and {len(related_edges)} edge(s)."
        )
        return {"investigation_focus": focus}

    @staticmethod
    def _plan_investigation_strategy(state: AnalysisState) -> Dict[str, Any]:
        """Select a bounded next-analysis strategy from existing evidence gaps.

        This is planning only: no new binary analysis is executed by this command.
        """
        focus = state.facts.get("investigation_focus", {}) or {}
        status = str(focus.get("status", "UNKNOWN"))
        target = focus.get("selected_target") or {}
        kind = str(target.get("kind", "unknown"))
        nodes = focus.get("nodes", []) or []
        edges = focus.get("edges", []) or []
        function_evidence = focus.get("function_evidence", []) or []

        gaps = []
        strategies = []

        node_types = {str(node.get("type", "")).lower() for node in nodes if isinstance(node, dict)}
        edge_kinds = {str(edge.get("kind", "")).lower() for edge in edges if isinstance(edge, dict)}

        if status in {"NO_TARGETS", "INVALID_SELECTION"}:
            gaps.append("No valid investigation focus is available.")
            strategies.append({
                "strategy_id": "refresh_investigation_queue",
                "priority": 1,
                "reason": "A valid selected target is required before evidence-specific analysis.",
                "analysis_commands": ["prioritize_investigations", "expand_investigation"],
            })
        else:
            if "instruction" in node_types and not any(k in edge_kinds for k in {"defines", "uses", "aliases"}):
                gaps.append("Instruction evidence lacks local dataflow relationships.")
                strategies.append({
                    "strategy_id": "instruction_dataflow",
                    "priority": 2,
                    "reason": "The target contains instruction evidence but no direct dataflow edge is present.",
                    "analysis_commands": ["deep_analyze_functions"],
                })
            if "object" in node_types and kind in {"object_api_path", "object_capacity"}:
                if not any(k in edge_kinds for k in {"aliases", "passes_to", "uses", "defines"}):
                    gaps.append("Object evidence lacks alias/usage relationships.")
                    strategies.append({
                        "strategy_id": "object_relationship_expansion",
                        "priority": 3,
                        "reason": "Object-to-use relationships are not represented in the selected packet.",
                        "analysis_commands": ["build_evidence_graph", "query_evidence_graph"],
                    })
            if "api" in node_types and not function_evidence:
                gaps.append("API evidence is not linked to a matching function analysis.")
                strategies.append({
                    "strategy_id": "function_api_context",
                    "priority": 4,
                    "reason": "The API endpoint is known but its containing function evidence is missing.",
                    "analysis_commands": ["deep_analyze_functions", "correlate_function_flows"],
                })
            if kind == "object_capacity":
                metadata = target.get("metadata", {}) or {}
                status_value = str(metadata.get("status", "")).upper()
                if status_value in {"UNKNOWN_CAPACITY", "UNKNOWN_LENGTH"}:
                    gaps.append(f"Capacity triage remains unresolved: {status_value}.")
                    strategies.append({
                        "strategy_id": "capacity_resolution",
                        "priority": 1,
                        "reason": "The selected memory operation lacks a recoverable constant capacity or length.",
                        "analysis_commands": ["deep_analyze_functions"],
                    })
            if not strategies:
                gaps.append("No higher-confidence evidence gap matched the current static strategy catalog.")
                strategies.append({
                    "strategy_id": "static_evidence_review",
                    "priority": 5,
                    "reason": "Preserve the current evidence packet and continue with existing correlation stages.",
                    "analysis_commands": ["correlate_function_flows"],
                })

        strategies = sorted(
            strategies,
            key=lambda item: (int(item.get("priority", 999)), str(item.get("strategy_id", ""))),
        )[:5]
        result = {
            "version": 1,
            "status": "PLANNED" if status not in {"NO_TARGETS", "INVALID_SELECTION"} else "BLOCKED",
            "target_rank": target.get("rank"),
            "target_kind": kind,
            "evidence_gap_count": len(gaps),
            "evidence_gaps": gaps[:10],
            "strategies": strategies,
            "limitations": [
                "Strategies are deterministic static-analysis recommendations, not proof of vulnerability.",
                "The command does not execute any strategy or mutate the evidence graph.",
                "A strategy may name a command that has already completed; orchestration must verify freshness before re-running analysis.",
            ],
        }
        state.observations.append(
            f"Planned {len(strategies)} investigation strategy(ies) from {len(gaps)} evidence gap(s)."
        )
        return {"investigation_strategy": result}

    @staticmethod
    def _evidence_fingerprint(value: Any) -> str:
        encoded = json.dumps(value, sort_keys=True, separators=(",", ":"), default=str)
        return hashlib.sha256(encoded.encode("utf-8")).hexdigest()

    @staticmethod
    def _execute_investigation_strategy(state: AnalysisState) -> Dict[str, Any]:
        """Execute one bounded strategy without blindly rerunning completed commands."""
        plan = state.facts.get("investigation_strategy", {}) or {}
        focus = state.facts.get("investigation_focus", {}) or {}
        strategies = plan.get("strategies", []) or []
        selected = focus.get("selected_target") or {}
        if plan.get("status") == "BLOCKED" or not strategies:
            return {"strategy_execution": {
                "version": 1,
                "status": "BLOCKED",
                "strategy_id": None,
                "target_rank": selected.get("rank"),
                "actions": [],
                "refreshed_commands": [],
                "skipped_commands": [],
                "evidence_changed": False,
                "reason": "No executable investigation strategy is available.",
                "limitations": ["Execution is fail-closed when the Phase 22 strategy is blocked or empty."],
            }}

        strategy = strategies[0]
        strategy_id = str(strategy.get("strategy_id", ""))
        before = {
            "function_analyses": state.facts.get("function_analyses", []),
            "evidence_graph": state.facts.get("evidence_graph", {}),
            "evidence_queries": state.facts.get("evidence_queries", {}),
            "investigation_targets": state.facts.get("investigation_targets", {}),
            "investigation_focus": focus,
        }
        refreshed = []
        skipped = []
        actions = []

        if strategy_id in {"instruction_dataflow", "capacity_resolution", "function_api_context"}:
            metadata = selected.get("metadata", {}) or {}
            function_name = str(metadata.get("function", "")).strip()
            target_va = metadata.get("call_va")
            target = None
            for candidate in state.facts.get("analysis_targets", []) or []:
                if not isinstance(candidate, dict):
                    continue
                if function_name and str(candidate.get("name", "")) == function_name:
                    target = candidate
                    break
                if target_va is not None and str(candidate.get("va", candidate.get("addr", ""))).lower() == str(target_va).lower():
                    target = candidate
                    break
            if target is None:
                return {"strategy_execution": {
                    "version": 1,
                    "status": "BLOCKED",
                    "strategy_id": strategy_id,
                    "target_rank": selected.get("rank"),
                    "actions": [],
                    "refreshed_commands": [],
                    "skipped_commands": list(strategy.get("analysis_commands", [])),
                    "evidence_changed": False,
                    "reason": "The selected strategy requires a resolvable prioritized function target.",
                    "limitations": ["No fallback function was selected; execution fails closed."],
                }}

            existing = state.facts.get("function_analyses", []) or []
            before_target = next(
                (item for item in existing
                 if isinstance(item, dict)
                 and (str(item.get("name", "")) == str(target.get("name", ""))
                      or str(item.get("va", item.get("addr", ""))).lower()
                      == str(target.get("va", target.get("addr", ""))).lower())),
                None,
            )
            old_fp = AnalysisCommandRegistry._evidence_fingerprint(before_target)
            original_targets = state.facts.get("analysis_targets")
            state.facts["analysis_targets"] = [target]
            try:
                targeted = AnalysisCommandRegistry._deep_analyze_functions(state).get("function_analyses", [])
            finally:
                state.facts["analysis_targets"] = original_targets
            if targeted:
                refreshed_analysis = targeted[0]
                merged = [
                    item for item in existing
                    if not (
                        isinstance(item, dict)
                        and (
                            str(item.get("name", "")) == str(refreshed_analysis.get("name", ""))
                            or str(item.get("va", item.get("addr", ""))).lower()
                            == str(refreshed_analysis.get("va", refreshed_analysis.get("addr", ""))).lower()
                        )
                    )
                ]
                merged.append(refreshed_analysis)
                state.facts["function_analyses"] = sorted(
                    merged,
                    key=lambda item: (
                        str(item.get("name", "")),
                        str(item.get("va", item.get("addr", ""))),
                    ),
                )
                refreshed.append("targeted_function_analysis")
                actions.append({
                    "action": "targeted_function_analysis",
                    "function": refreshed_analysis.get("name"),
                    "va": refreshed_analysis.get("va", refreshed_analysis.get("addr")),
                    "evidence_before": old_fp,
                    "evidence_after": AnalysisCommandRegistry._evidence_fingerprint(refreshed_analysis),
                })
            else:
                skipped.append("targeted_function_analysis")

        elif strategy_id == "object_relationship_expansion":
            old_fp = AnalysisCommandRegistry._evidence_fingerprint(state.facts.get("evidence_graph", {}))
            state.add_facts(AnalysisCommandRegistry._build_evidence_graph(state))
            state.add_facts(AnalysisCommandRegistry._query_evidence_graph(state))
            refreshed.extend(["build_evidence_graph", "query_evidence_graph"])
            actions.append({
                "action": "refresh_evidence_graph",
                "evidence_before": old_fp,
                "evidence_after": AnalysisCommandRegistry._evidence_fingerprint(state.facts.get("evidence_graph", {})),
            })

        elif strategy_id == "refresh_investigation_queue":
            state.add_facts(AnalysisCommandRegistry._prioritize_investigations(state))
            state.add_facts(AnalysisCommandRegistry._expand_investigation(state))
            state.add_facts(AnalysisCommandRegistry._plan_investigation_strategy(state))
            refreshed.extend([
                "prioritize_investigations",
                "expand_investigation",
                "plan_investigation_strategy",
            ])
            actions.append({"action": "refresh_investigation_queue", "target_rank": selected.get("rank")})

        elif strategy_id == "static_evidence_review":
            actions.append({
                "action": "preserve_evidence",
                "reason": "No stronger static evidence gap was identified.",
            })
        else:
            skipped.extend(strategy.get("analysis_commands", []))

        after = {
            "function_analyses": state.facts.get("function_analyses", []),
            "evidence_graph": state.facts.get("evidence_graph", {}),
            "evidence_queries": state.facts.get("evidence_queries", {}),
            "investigation_targets": state.facts.get("investigation_targets", {}),
            "investigation_focus": state.facts.get("investigation_focus", {}),
        }
        changed = AnalysisCommandRegistry._evidence_fingerprint(before) != AnalysisCommandRegistry._evidence_fingerprint(after)
        state.observations.append(
            f"Executed investigation strategy '{strategy_id}'; evidence_changed={changed}."
        )
        return {"strategy_execution": {
            "version": 1,
            "status": "COMPLETED" if strategy_id in {
                "instruction_dataflow", "capacity_resolution", "function_api_context",
                "object_relationship_expansion", "refresh_investigation_queue",
                "static_evidence_review",
            } else "SKIPPED",
            "strategy_id": strategy_id,
            "target_rank": selected.get("rank"),
            "actions": actions[:5],
            "refreshed_commands": refreshed[:10],
            "skipped_commands": skipped[:10],
            "evidence_changed": changed,
            "reason": str(strategy.get("reason", "")),
            "limitations": [
                "Execution is bounded to one selected strategy and existing static-analysis primitives.",
                "Completed pipeline commands are not blindly rerun; targeted refreshes are explicitly recorded as strategy actions.",
                "Results remain static evidence and do not establish runtime reachability, taint, exploitability, or vulnerability severity.",
            ],
        }}

    @staticmethod
    def _investigation_target_identity(state: AnalysisState, target: Dict[str, Any]) -> str:
        """Return a stable identity independent of mutable rank and evidence metadata."""
        kind = str(target.get("kind", "unknown")).strip().lower()
        path = [str(item).strip() for item in (target.get("path") or [])]
        explicit_id = target.get("target_id")
        if explicit_id:
            identity = {"target_id": str(explicit_id).strip(), "kind": kind}
        elif path:
            identity = {"kind": kind, "path": path}
        else:
            metadata = target.get("metadata", {}) or {}
            stable_metadata = {
                key: str(metadata[key]).strip()
                for key in ("function", "call_va", "api", "object_id")
                if metadata.get(key) is not None
            }
            identity = {"kind": kind, "metadata": stable_metadata}
        return AnalysisCommandRegistry._evidence_fingerprint({
            "artifact_sha256": str(state.sha256).lower(),
            "target": identity,
        })

    @staticmethod
    def _investigation_strategy_identity(
        state: AnalysisState, strategy: Dict[str, Any], target: Dict[str, Any]
    ) -> str:
        """Identify a strategy/target pair without mutable target metadata."""
        return AnalysisCommandRegistry._evidence_fingerprint({
            "strategy_id": str(strategy.get("strategy_id", "")).strip(),
            "target_id": AnalysisCommandRegistry._investigation_target_identity(state, target),
        })

    @staticmethod
    def _investigation_evidence_fingerprints(snapshot: Dict[str, Any]) -> Dict[str, str]:
        """Fingerprint each evidence domain independently for cycle-level provenance."""
        return {
            key: AnalysisCommandRegistry._evidence_fingerprint(snapshot.get(key, {}))
            for key in (
                "function_analyses",
                "evidence_graph",
                "evidence_queries",
                "investigation_targets",
                "investigation_focus",
            )
        }

    @staticmethod
    def _iterate_investigation(state: AnalysisState) -> Dict[str, Any]:
        """Execute distinct strategies and preserve a bounded, immutable execution trace."""
        execution = state.facts.get("strategy_execution", {}) or {}
        max_iterations = state.investigation_max_iterations
        hard_limit = 5
        if (
            isinstance(max_iterations, bool)
            or not isinstance(max_iterations, int)
            or max_iterations < 1
            or max_iterations > hard_limit
        ):
            return {"investigation_iteration": {
                "version": 3, "status": "BLOCKED", "iterations": [],
                "execution_history": [], "iteration_count": 0,
                "max_iterations": max_iterations, "stop_reason": "INVALID_LOOP_POLICY",
                "limitations": [f"Investigation iteration count must be between 1 and {hard_limit}."],
            }}
        if execution.get("status") != "COMPLETED":
            return {"investigation_iteration": {
                "version": 3, "status": "BLOCKED", "iterations": [],
                "execution_history": [], "iteration_count": 0,
                "max_iterations": max_iterations, "stop_reason": "STRATEGY_NOT_COMPLETED",
                "limitations": ["No adaptive loop runs when the initial strategy execution did not complete."],
            }}

        history = []
        execution_history = []
        attempted = set()
        current_focus = state.facts.get("investigation_focus", {}) or {}
        current_strategy = state.facts.get("investigation_strategy", {}) or {}
        initial_target = current_focus.get("selected_target") or {}
        initial_strategies = current_strategy.get("strategies", []) or []
        initial_strategy = next(
            (item for item in initial_strategies
             if item.get("strategy_id") == execution.get("strategy_id")),
            None,
        ) or (
            initial_strategies[0] if initial_strategies
            else {"strategy_id": execution.get("strategy_id")}
        )
        initial_target_id = (
            AnalysisCommandRegistry._investigation_target_identity(state, initial_target)
            if initial_target else None
        )
        initial_strategy_key = (
            AnalysisCommandRegistry._investigation_strategy_identity(
                state, initial_strategy, initial_target
            )
            if initial_strategy and initial_target else None
        )
        if initial_strategy_key:
            attempted.add(initial_strategy_key)

        def evidence_snapshot() -> Dict[str, Any]:
            return {
                "function_analyses": state.facts.get("function_analyses", []),
                "evidence_graph": state.facts.get("evidence_graph", {}),
                "evidence_queries": state.facts.get("evidence_queries", {}),
                "investigation_targets": state.facts.get("investigation_targets", {}),
                "investigation_focus": state.facts.get("investigation_focus", {}),
            }

        initial_snapshot = evidence_snapshot()
        execution_history.append({
            "phase": "initial",
            "cycle": 0,
            "strategy_id": execution.get("strategy_id") or initial_strategy.get("strategy_id"),
            "strategy_key": initial_strategy_key,
            "target_id": initial_target_id,
            "target_kind": initial_target.get("kind"),
            "target_path": list(initial_target.get("path", []) or []),
            "status": execution.get("status"),
            "evidence_before": None,
            "evidence_after": AnalysisCommandRegistry._evidence_fingerprint(initial_snapshot),
            "evidence_delta": {},
            "execution_result": copy.deepcopy(execution),
            "limitations": [
                "The initial strategy execution predates this trace boundary; its pre-execution evidence snapshot is unavailable."
            ],
        })

        stop_reason = "MAX_ITERATIONS"
        current_queue = state.facts.get("investigation_targets", {}) or {}
        for iteration in range(1, max_iterations + 1):
            state.add_facts(AnalysisCommandRegistry._build_evidence_graph(state))
            state.add_facts(AnalysisCommandRegistry._query_evidence_graph(state))
            state.add_facts(AnalysisCommandRegistry._prioritize_investigations(state))
            state.add_facts(AnalysisCommandRegistry._expand_investigation(state))
            state.add_facts(AnalysisCommandRegistry._plan_investigation_strategy(state))

            current_queue = state.facts.get("investigation_targets", {}) or {}
            current_focus = state.facts.get("investigation_focus", {}) or {}
            current_strategy = state.facts.get("investigation_strategy", {}) or {}
            selected = current_focus.get("selected_target") or {}
            target_id = (
                AnalysisCommandRegistry._investigation_target_identity(state, selected)
                if selected else None
            )

            if not current_queue.get("targets"):
                stop_reason = "TARGET_EXHAUSTED"
                history.append({
                    "iteration": iteration, "status": "STOPPED", "strategy_id": None,
                    "target_id": target_id, "evidence_changed": False,
                    "selected_rank": selected.get("rank"),
                    "reason": "No investigation targets remain after refresh.",
                })
                break

            strategies = current_strategy.get("strategies", []) or []
            if current_strategy.get("status") != "PLANNED" or not strategies:
                stop_reason = "NO_EXECUTABLE_STRATEGY"
                history.append({
                    "iteration": iteration, "status": "STOPPED", "strategy_id": None,
                    "target_id": target_id, "evidence_changed": False,
                    "selected_rank": selected.get("rank"),
                    "reason": "The refreshed strategy plan is blocked or empty.",
                })
                break

            next_strategy = next(
                (item for item in strategies
                 if AnalysisCommandRegistry._investigation_strategy_identity(
                     state, item, selected
                 ) not in attempted),
                None,
            )
            if next_strategy is None:
                stop_reason = "STRATEGIES_EXHAUSTED"
                history.append({
                    "iteration": iteration, "status": "STOPPED", "strategy_id": None,
                    "target_id": target_id, "evidence_changed": False,
                    "selected_rank": selected.get("rank"),
                    "reason": "All strategies for the stable target identity were already attempted.",
                })
                break

            strategy_key = AnalysisCommandRegistry._investigation_strategy_identity(
                state, next_strategy, selected
            )
            attempted.add(strategy_key)
            state.facts["investigation_strategy"] = {
                **current_strategy,
                "strategies": [next_strategy] + [
                    item for item in strategies if item is not next_strategy
                ],
            }

            # Measure the strategy's own evidence delta after refresh/planning,
            # excluding graph reconstruction and queue-ranking changes.
            before_snapshot = evidence_snapshot()
            before_domains = AnalysisCommandRegistry._investigation_evidence_fingerprints(
                before_snapshot
            )
            before_fingerprint = AnalysisCommandRegistry._evidence_fingerprint(before_snapshot)

            execution_result = AnalysisCommandRegistry._execute_investigation_strategy(state)
            state.add_facts(execution_result)
            latest_execution = copy.deepcopy(state.facts.get("strategy_execution", {}) or {})
            if latest_execution.get("status") != "COMPLETED":
                stop_reason = "STRATEGY_EXECUTION_BLOCKED"
                record = {
                    "phase": "adaptive",
                    "cycle": iteration,
                    "strategy_id": next_strategy.get("strategy_id"),
                    "strategy_key": strategy_key,
                    "target_id": target_id,
                    "target_kind": selected.get("kind"),
                    "target_path": list(selected.get("path", []) or []),
                    "status": latest_execution.get("status", "UNKNOWN"),
                    "evidence_before": before_fingerprint,
                    "evidence_after": before_fingerprint,
                    "evidence_delta": {},
                    "execution_result": latest_execution,
                }
                execution_history.append(record)
                history.append({
                    "iteration": iteration,
                    "status": latest_execution.get("status", "UNKNOWN"),
                    "strategy_id": next_strategy.get("strategy_id"),
                    "strategy_key": strategy_key,
                    "target_id": target_id,
                    "selected_rank": selected.get("rank"),
                    "evidence_changed": False,
                    "execution": copy.deepcopy(latest_execution),
                    "reason": latest_execution.get(
                        "reason", "Strategy execution did not complete."
                    ),
                })
                break

            after_snapshot = evidence_snapshot()
            after_domains = AnalysisCommandRegistry._investigation_evidence_fingerprints(
                after_snapshot
            )
            after_fingerprint = AnalysisCommandRegistry._evidence_fingerprint(after_snapshot)
            domain_delta = {
                key: {
                    "changed": before_domains[key] != after_domains[key],
                    "before": before_domains[key],
                    "after": after_domains[key],
                }
                for key in before_domains
            }
            changed = before_fingerprint != after_fingerprint
            record = {
                "phase": "adaptive",
                "cycle": iteration,
                "strategy_id": next_strategy.get("strategy_id"),
                "strategy_key": strategy_key,
                "target_id": target_id,
                "target_kind": selected.get("kind"),
                "target_path": list(selected.get("path", []) or []),
                "status": latest_execution.get("status"),
                "evidence_before": before_fingerprint,
                "evidence_after": after_fingerprint,
                "evidence_delta": domain_delta,
                "execution_result": latest_execution,
            }
            execution_history.append(record)
            history.append({
                "iteration": iteration,
                "status": "COMPLETED",
                "strategy_id": next_strategy.get("strategy_id"),
                "strategy_key": strategy_key,
                "target_id": target_id,
                "selected_rank": selected.get("rank"),
                "evidence_changed": changed,
                "execution_evidence_changed": bool(latest_execution.get("evidence_changed", False)),
                "evidence_before": before_fingerprint,
                "evidence_after": after_fingerprint,
                "evidence_delta": domain_delta,
                "action_count": len(latest_execution.get("actions", []) or []),
                "target_count": current_queue.get("summary", {}).get("returned_count", 0),
                "execution": copy.deepcopy(latest_execution),
            })

            if not changed:
                stop_reason = "NO_EVIDENCE_CHANGE"
                break
            if iteration == max_iterations:
                stop_reason = "MAX_ITERATIONS"
                state.add_facts(AnalysisCommandRegistry._build_evidence_graph(state))
                state.add_facts(AnalysisCommandRegistry._query_evidence_graph(state))
                state.add_facts(AnalysisCommandRegistry._prioritize_investigations(state))
                state.add_facts(AnalysisCommandRegistry._expand_investigation(state))
                state.add_facts(AnalysisCommandRegistry._plan_investigation_strategy(state))

        current_focus = state.facts.get("investigation_focus", {}) or {}
        current_strategy = state.facts.get("investigation_strategy", {}) or {}
        final_target = current_focus.get("selected_target") or {}
        pending = [
            item for item in (current_strategy.get("strategies", []) or [])
            if AnalysisCommandRegistry._investigation_strategy_identity(
                state, item, final_target
            ) not in attempted
        ]
        state.observations.append(
            f"Completed adaptive investigation loop: {len(history)} cycle(s), "
            f"{len(execution_history)} retained execution record(s), stop={stop_reason}."
        )
        return {"investigation_iteration": {
            "version": 3,
            "status": "COMPLETED",
            "iterations": history,
            "execution_history": execution_history,
            "execution_history_count": len(execution_history),
            "iteration_count": sum(
                1 for item in history if item.get("status") == "COMPLETED"
            ),
            "cycle_count": len(history),
            "max_iterations": max_iterations,
            "stop_reason": stop_reason,
            "final_target_id": (
                AnalysisCommandRegistry._investigation_target_identity(state, final_target)
                if final_target else None
            ),
            "final_target_rank": final_target.get("rank"),
            "final_target_kind": final_target.get("kind"),
            "pending_strategy_ids": [
                str(item.get("strategy_id")) for item in pending[:5]
            ],
            "limitations": [
                f"The adaptive loop is bounded to {max_iterations} additional strategy executions (hard ceiling: {hard_limit}).",
                "Strategy/target deduplication uses artifact hash, target kind, and stable evidence path; mutable rank and metadata are excluded.",
                "Each execution record preserves the executor result and per-domain evidence fingerprints.",
                "The initial strategy's pre-execution evidence snapshot is unavailable because it predates this trace boundary.",
                "Only registered static-analysis refresh primitives are used; the target binary is never executed.",
                "Strategy exhaustion and evidence convergence stop the loop; they are not vulnerability conclusions.",
                "Rank changes remain triage signals, not vulnerability severity or exploitability conclusions.",
            ],
        }}

    @staticmethod
    def _correlate_function_flows(state: AnalysisState) -> Dict[str, Any]:
        """Correlate selected-function calls and API roles without claiming runtime flow."""
        objective = state.objective
        profiles = {
            "general": {
                "sources": {"recv", "recvfrom", "read", "readfile", "winhttpreaddata",
                    "internetreadfile", "getenvironmentvariable", "getcommandlinea",
                    "getcommandlinew", "getmodulefilenamea", "getmodulefilenamew"},
                "sinks": {"connect", "send", "sendto", "writefile", "createprocessa",
                    "createprocessw", "system", "execve", "virtualprotect", "regsetvalueexw",
                    "createservicew", "memcpy", "strcpy", "strcat", "sprintf"},
            },
            "network": {
                "sources": {"recv", "recvfrom", "read", "winhttpreaddata",
                    "internetreadfile", "curl_easy_perform"},
                "sinks": {"connect", "wsaconnect", "send", "sendto", "winhttpsendrequest",
                    "httpsendrequesta", "httpsendrequestw", "internetconnect"},
            },
            "persistence": {
                "sources": {"getenvironmentvariablea", "getenvironmentvariablew",
                    "getmodulefilenamea", "getmodulefilenamew", "getcommandlinea",
                    "getcommandlinew"},
                "sinks": {"regsetvalueexa", "regsetvalueexw", "regcreatekeyexa",
                    "regcreatekeyexw", "createservicea", "createservicew",
                    "startservicea", "startservicew", "system", "execve"},
            },
            "credential-access": {
                "sources": {"readprocessmemory", "minidumpwritedump", "credreadw",
                    "credread", "cryptunprotectdata", "lsaopenpolicy", "samopenuser",
                    "logonusera", "logonuserw"},
                "sinks": {"send", "sendto", "winhttpsendrequest", "writefile",
                    "regsetvalueexa", "regsetvalueexw"},
            },
            "vulnerability-research": {
                "sources": {"recv", "recvfrom", "read", "readfile", "winhttpreaddata",
                    "internetreadfile", "fread", "gets", "scanf", "deserialize"},
                "sinks": {"memcpy", "memmove", "strcpy", "strncpy", "strcat",
                    "sprintf", "vsprintf", "snprintf", "heapalloc", "malloc",
                    "realloc", "virtualalloc", "mmap"},
            },
        }
        profile = profiles.get(objective, profiles["general"])
        analyses = [
            item for item in state.facts.get("function_analyses", [])
            if isinstance(item, dict) and item.get("status") != "FAILED"
        ]
        targets = state.facts.get("analysis_targets", [])
        target_by_name = {
            str(item.get("name", "")).lower(): item
            for item in targets if isinstance(item, dict) and item.get("name")
        }
        target_by_va = {}
        for item in targets:
            if not isinstance(item, dict):
                continue
            va = AnalysisCommandRegistry._parse_address(item.get("va", item.get("addr")))
            if va is not None:
                target_by_va[va] = item

        analysis_by_name = {
            str(item.get("name", "")).lower(): item
            for item in analyses if item.get("name")
        }
        analysis_by_va = {}
        for item in analyses:
            va = AnalysisCommandRegistry._parse_address(item.get("va", item.get("addr")))
            if va is not None:
                analysis_by_va[va] = item

        relationships = []
        adjacency: Dict[str, Set[str]] = {
            str(item.get("name")): set() for item in analyses if item.get("name")
        }
        api_evidence = []
        function_roles: Dict[str, Dict[str, List[Dict[str, str]]]] = {}

        for analysis in analyses:
            caller = str(analysis.get("name", ""))
            if not caller:
                continue
            roles = {"sources": [], "sinks": []}
            for raw_callee in analysis.get("called_functions", []) or []:
                callee = str(raw_callee).strip()
                if not callee:
                    continue
                normalized = callee.lower().split("@")[0]
                internal_target = target_by_name.get(normalized)
                if internal_target is None and normalized.startswith("sub_"):
                    callee_va = AnalysisCommandRegistry._parse_address(
                        "0x" + normalized[4:] if not normalized[4:].startswith("0x") else normalized[4:]
                    )
                    if callee_va is not None:
                        internal_target = target_by_va.get(callee_va)
                if internal_target is None:
                    internal_target = target_by_name.get(normalized.replace("@plt", ""))
                if internal_target is not None:
                    callee_name = str(internal_target.get("name", callee))
                    if callee_name in adjacency:
                        adjacency[caller].add(callee_name)
                    relationships.append({
                        "caller": caller,
                        "callee": callee_name,
                        "kind": "direct_or_resolved_call",
                        "evidence": "decoded call target resolved to an indexed analysis target",
                        "confidence": "medium",
                    })
                else:
                    relationships.append({
                        "caller": caller,
                        "callee": callee,
                        "kind": "external_or_unresolved_call",
                        "evidence": "callee name recovered from function disassembly",
                        "confidence": "medium" if not normalized.startswith("sub_") else "low",
                    })
                api_name = normalized.replace(" ", "")
                for role in ("sources", "sinks"):
                    if api_name in profile[role]:
                        evidence = {
                            "function": caller,
                            "api": callee,
                            "role": role[:-1],
                            "objective": objective,
                            "evidence": "decoded call target in function analysis",
                            "confidence": "medium",
                        }
                        roles[role].append(evidence)
                        api_evidence.append(evidence)
            function_roles[caller] = roles

        def find_path(start: str, goal: str) -> Optional[List[str]]:
            queue = [[start]]
            visited = {start}
            while queue:
                path = queue.pop(0)
                current = path[-1]
                if current == goal:
                    return path
                for neighbor in sorted(adjacency.get(current, set())):
                    if neighbor not in visited:
                        visited.add(neighbor)
                        queue.append(path + [neighbor])
            return None

        source_functions = [
            name for name, roles in function_roles.items() if roles["sources"]
        ]
        sink_functions = [
            name for name, roles in function_roles.items() if roles["sinks"]
        ]
        paths = []
        for source_name in source_functions:
            for sink_name in sink_functions:
                path = find_path(source_name, sink_name)
                if path is None:
                    continue
                paths.append({
                    "objective": objective,
                    "source_function": source_name,
                    "sink_function": sink_name,
                    "function_path": path,
                    "source_evidence": function_roles[source_name]["sources"],
                    "sink_evidence": function_roles[sink_name]["sinks"],
                    "confidence": "heuristic",
                    "interpretation": (
                        "Static call-graph reachability only; this does not prove that "
                        "source data reaches the sink at runtime."
                    ),
                })

        # Referenced strings are retained as contextual evidence, never mislabeled as
        # tainted inputs or proof of a data-flow edge.
        string_context = []
        for analysis in analyses:
            for item in analysis.get("referenced_strings", []) or []:
                if isinstance(item, dict) and item.get("value"):
                    string_context.append({
                        "function": analysis.get("name"),
                        "va": item.get("va"),
                        "value": str(item.get("value"))[:240],
                        "evidence": "RIP-relative string reference",
                    })

        from reverse_forge.vulnerability_intelligence import analyze_function_analyses
        vulnerability_intelligence = analyze_function_analyses(analyses, artifact=state.target_path,
            abi=str(state.facts.get("abi", "sysv")))
        semantic_paths = vulnerability_intelligence["source_sink_paths"]
        from reverse_forge.control_flow_recovery import recover_control_flow
        control_flow_recovery = recover_control_flow(analyses)
        from reverse_forge.interprocedural_dataflow import recover_interprocedural_dataflow
        interprocedural_dataflow = recover_interprocedural_dataflow(
            analyses, control_flow_recovery, abi=state.facts.get("abi")
        )
        from reverse_forge.interprocedural_summaries import recover_interprocedural_summaries
        interprocedural_summaries = recover_interprocedural_summaries(
            analyses, control_flow_recovery, abi=state.facts.get("abi")
        )
        memory_dataflow = [
            {"function": item.get("name"), **(item.get("memory_dataflow") or {})}
            for item in analyses if isinstance(item.get("memory_dataflow"), dict)
        ]
        from reverse_forge.type_recovery import recover_type_evidence
        type_recovery = recover_type_evidence(
            analyses, interprocedural_dataflow, interprocedural_summaries,
            abi=state.facts.get("abi"),
        )
        memory_summary = {
            "functions_analyzed": len(memory_dataflow),
            "memory_accesses": sum(item.get("summary", {}).get("access_count", 0) for item in memory_dataflow),
            "memory_definitions": sum(item.get("summary", {}).get("memory_definitions", 0) for item in memory_dataflow),
            "must_reaching_loads": sum(item.get("summary", {}).get("must_reaching_loads", 0) for item in memory_dataflow),
            "ambiguous_loads": sum(item.get("summary", {}).get("ambiguous_loads", 0) for item in memory_dataflow),
            "unknown_accesses": sum(item.get("summary", {}).get("unknown_accesses", 0) for item in memory_dataflow),
            "alias_pairs": sum(item.get("summary", {}).get("alias_pairs", 0) for item in memory_dataflow),
            "converged_functions": sum(bool(item.get("summary", {}).get("converged")) for item in memory_dataflow),
        }
        summary = {
            "objective": objective,
            "analyzed_functions": len(analyses),
            "call_relationships": len(relationships),
            "internal_call_edges": sum(1 for edge in relationships if edge["kind"] == "direct_or_resolved_call"),
            "source_functions": len(source_functions),
            "sink_functions": len(sink_functions),
            "candidate_paths": len(semantic_paths),
            "call_graph_correlations": len(paths),
            "string_context_items": len(string_context),
            "recovered_call_edges": control_flow_recovery["summary"]["call_edge_count"],
            "validated_indirect_call_edges": control_flow_recovery["summary"]["edge_counts_by_kind"].get("validated_indirect_call", 0),
            "tail_call_edges": control_flow_recovery["summary"]["edge_counts_by_kind"].get("tail_call", 0),
            "unresolved_call_sites": control_flow_recovery["summary"]["unresolved_call_site_count"],
            "recursive_components": control_flow_recovery["summary"]["recursive_component_count"],
            "interprocedural_must_arguments": interprocedural_dataflow["summary"]["must_propagated_arguments"],
            "interprocedural_ambiguous_arguments": interprocedural_dataflow["summary"]["ambiguous_or_may_arguments"],
            "interprocedural_unresolved_arguments": interprocedural_dataflow["summary"]["unresolved_argument_slots"],
            "interprocedural_unknown_abi_calls": interprocedural_dataflow["summary"]["calls_with_unknown_abi"],
            "interprocedural_return_summaries": interprocedural_summaries["summary"]["functions_with_resolved_returns"],
            "interprocedural_parameter_return_flows": interprocedural_summaries["summary"]["parameter_to_return_flows"],
            "interprocedural_composed_call_returns": interprocedural_summaries["summary"]["composed_call_return_flows"],
            "interprocedural_summary_iterations": interprocedural_summaries["summary"]["fixed_point_iterations"],
            "memory_dataflow": memory_summary,
            "type_recovery": type_recovery["summary"],
            "type_recovery_parameter_candidates": type_recovery["summary"]["parameter_candidates"],
            "type_recovery_pointer_candidates": type_recovery["summary"]["pointer_parameter_candidates"],
            "type_recovery_object_layout_candidates": type_recovery["summary"]["object_layout_candidates"],
            "limitations": [
                "Only prioritized functions are included in the current graph.",
                "Indirect calls and unresolved targets may be missing.",
                "Call-graph reachability is not proof of runtime execution or taint propagation.",
                "Semantic candidates require same-function CFG must-reaching register def-use evidence.",
            ],
        }
        state.observations.append(
            f"Correlated {len(relationships)} call relationships, {len(paths)} call-graph context path(s), "
            f"and {len(semantic_paths)} evidence-gated semantic path(s) for '{objective}'."
        )
        return {
            "function_relationships": relationships,
            "function_api_evidence": api_evidence,
            "source_sink_paths": paths + semantic_paths,
            "semantic_source_sink_paths": semantic_paths,
            "vulnerability_intelligence": vulnerability_intelligence,
            "function_string_context": string_context,
            "relationship_summary": summary,
            "control_flow_recovery": control_flow_recovery,
            "interprocedural_dataflow": interprocedural_dataflow,
            "interprocedural_summaries": interprocedural_summaries,
            "memory_dataflow": memory_dataflow,
            "type_recovery": type_recovery,
        }

    @staticmethod
    def _build_context(state: AnalysisState) -> Dict[str, Any]:
        return {"context": state.context_packet()}

    @staticmethod
    def _build_dossier(state: AnalysisState) -> Dict[str, Any]:
        """Build a deterministic dossier from published facts without rematerializing the target.

        The orchestrator has already produced bounded, target-bound evidence. Re-running
        the legacy monolithic BinaryIntelEngine dossier here would repeat whole-image
        extraction and invoke specialist engines outside the command dependency graph.
        This dossier therefore reports only recorded facts and labels incomplete scopes.
        """
        state.check_cancelled()
        facts = state.facts
        metadata = facts.get("metadata", {})
        strings = facts.get("strings", {})
        if not isinstance(metadata, dict) or not isinstance(strings, dict):
            raise ValueError("dossier_metadata_and_strings_must_be_mappings")

        def bounded_list(value: Any, limit: int) -> List[Any]:
            if not isinstance(value, list):
                return []
            result: List[Any] = []
            for item in value[:limit]:
                state.check_cancelled()
                result.append(item)
            return result

        capabilities = bounded_list(facts.get("capabilities"), 500)
        functions = bounded_list(facts.get("functions"), 10000)
        xrefs = bounded_list(facts.get("xrefs"), 5000)
        analyses = bounded_list(facts.get("function_analyses"), 2000)
        vulnerability_intelligence = facts.get("vulnerability_intelligence", {})
        if not isinstance(vulnerability_intelligence, dict):
            vulnerability_intelligence = {}
        vulnerability_summary = vulnerability_intelligence.get("summary", {})
        if not isinstance(vulnerability_summary, dict):
            vulnerability_summary = {}
        vulnerabilities = bounded_list(
            vulnerability_intelligence.get("findings", facts.get("vulnerabilities", [])), 1000
        )

        scan_names = ("string_scan", "function_scan", "xref_scan", "capability_scan")
        scans = {
            name: (
                dict(facts[name]) if isinstance(facts.get(name), dict)
                else {"status": "unknown"}
            )
            for name in scan_names
        }
        imported_symbols = metadata.get("imported_symbols", [])
        if not isinstance(imported_symbols, list):
            imported_symbols = []
        exported_symbols = metadata.get("exported_symbols", [])
        if not isinstance(exported_symbols, list):
            exported_symbols = []
        incomplete_scans = [
            name for name, scan in scans.items()
            if scan.get("status") not in {
                "complete", "complete_for_selected_ranges", "complete_for_target"
            }
        ]
        failed_commands = list(state.failed_commands)
        blocked_commands = [
            result.command_id for result in state.results
            if result.status in {"FAILED", "BUDGET_EXHAUSTED", "CANCELLED", "BLOCKED"}
        ]
        coverage_status = (
            "partial" if failed_commands or blocked_commands or incomplete_scans
            else "complete_for_recorded_scopes"
        )

        producer_by_fact: Dict[str, str] = {}
        for result in state.results:
            state.check_cancelled()
            for fact_name in result.produced:
                producer_by_fact.setdefault(fact_name, result.command_id)
        evidence_facts = (
            "metadata", "strings", "capabilities", "functions", "xrefs",
            "function_analyses", "evidence_graph", "function_relationships",
            "vulnerability_intelligence", "source_sink_paths", "memory_dataflow",
            "type_recovery",
        )
        provenance = {
            name: {
                "source_command": producer_by_fact.get(name, "initial_or_external_state"),
                "present": name in facts,
            }
            for name in evidence_facts
            if name in facts
        }

        graph = facts.get("evidence_graph", {})
        if not isinstance(graph, dict):
            graph = {}
        graph_nodes = graph.get("nodes", [])
        graph_edges = graph.get("edges", [])
        if not isinstance(graph_nodes, list):
            graph_nodes = []
        if not isinstance(graph_edges, list):
            graph_edges = []

        categorized_strings = {
            category: bounded_list(strings.get(category), 1000 if category != "general" else 200)
            for category in ("urls", "ips", "paths", "registry", "general")
        }
        limitations = [
            "This dossier summarizes facts published by the orchestrator; it does not rerun legacy whole-image specialist engines.",
            "Absence of a finding is not evidence that the corresponding behavior or vulnerability is absent.",
        ]
        for name in incomplete_scans:
            limitations.append(
                f"{name} is incomplete or has an unknown status ({scans[name].get('status', 'unknown')})."
            )
        if failed_commands:
            limitations.append(
                "One or more analysis commands failed; dependent or unavailable evidence may be missing."
            )

        dossier = {
            "schema_version": "2.0",
            "artifact": state.target_path,
            "size_bytes": state.size,
            "sha256": state.sha256,
            "format": metadata.get("detected_format", metadata.get("format", state.format)),
            "architecture": metadata.get("architecture", state.architecture),
            "entry_point": metadata.get("entry_point", state.entry_point),
            "image_base": metadata.get("image_base"),
            "entropy": metadata.get("entropy"),
            "mitigations": metadata.get("mitigations", {}),
            "sections": bounded_list(metadata.get("sections"), 8192),
            "imported_symbols_count": len(imported_symbols),
            "imported_symbols": bounded_list(imported_symbols, 1000),
            "exported_symbols": bounded_list(exported_symbols, 1000),
            "capabilities_count": len(facts.get("capabilities", [])) if isinstance(facts.get("capabilities"), list) else 0,
            "capabilities": capabilities,
            "vulnerabilities_count": vulnerability_summary.get(
                "finding_count", len(vulnerabilities)
            ),
            "vulnerability_risk_rating": vulnerability_summary.get("overall_risk_rating", "NOT_ASSESSED"),
            "vulnerabilities": vulnerabilities,
            "categorized_strings": categorized_strings,
            "top_xrefs": xrefs[:32],
            "functions": functions,
            "function_analyses": analyses,
            "function_relationships": bounded_list(facts.get("function_relationships"), 5000),
            "source_sink_paths": bounded_list(facts.get("source_sink_paths"), 2000),
            "memory_dataflow": facts.get("memory_dataflow", {}),
            "type_recovery": facts.get("type_recovery", {}),
            "evidence_graph": {
                "nodes": bounded_list(graph_nodes, 20000),
                "edges": bounded_list(graph_edges, 40000),
                "node_count": len(graph_nodes),
                "edge_count": len(graph_edges),
            },
            "analysis_coverage": {
                "status": coverage_status,
                "completed_commands": list(state.completed_commands),
                "failed_commands": failed_commands,
                "blocked_or_interrupted_commands": blocked_commands,
                "scans": scans,
                "incomplete_scans": incomplete_scans,
            },
            "provenance": provenance,
            "limitations": limitations,
        }
        state.check_cancelled()
        return {"dossier": dossier}


class AnalysisPlanner:
    """Dependency-aware planner. It never invents a command outside the registry."""

    def __init__(self, registry: Optional[AnalysisCommandRegistry] = None) -> None:
        self.registry = registry or AnalysisCommandRegistry()

    def next_command(self, state: AnalysisState) -> Optional[AnalysisCommand]:
        runnable = self.registry.runnable(state)
        if not runnable:
            return None

        # Deterministic priority: establish facts first, then correlations, then
        # context/dossier. This is the RE equivalent of Zenmap's scan progression.
        priority = {
            "identify_binary": 10,
            "extract_strings": 20,
            "index_functions": 30,
            "detect_capabilities": 40,
            "extract_xrefs": 50,
            "prioritize_functions": 60,
            "deep_analyze_functions": 70,
            "analyze_value_sets": 74,
            "validate_value_set_targets": 75,
            "analyze_taint_flows": 76,
            "build_evidence_graph": 80,
            "query_evidence_graph": 90,
            "prioritize_investigations": 100,
            "expand_investigation": 105,
            "plan_investigation_strategy": 107,
            "execute_investigation_strategy": 108,
            "iterate_investigation": 109,
            "correlate_function_flows": 110,
            "build_context": 120,
            "build_dossier": 130,
        }
        return min(runnable, key=lambda c: priority.get(c.command_id, 1000))

    def plan(self, state: AnalysisState, max_steps: int = 100) -> List[str]:
        planned: List[str] = []
        simulated_commands = set(state.completed_commands) | set(state.failed_commands)
        simulated_facts = set(state.facts.keys())
        priority = {
            "identify_binary": 10, "extract_strings": 20, "index_functions": 30,
            "detect_capabilities": 40, "extract_xrefs": 50,
            "prioritize_functions": 60, "deep_analyze_functions": 70,
            "analyze_value_sets": 74, "validate_value_set_targets": 75,
            "analyze_taint_flows": 76,
            "build_evidence_graph": 80, "query_evidence_graph": 90,
            "prioritize_investigations": 100, "expand_investigation": 105,
            "plan_investigation_strategy": 107, "execute_investigation_strategy": 108,
            "iterate_investigation": 109, "correlate_function_flows": 110, "build_context": 120, "build_dossier": 130,
        }
        for _ in range(max_steps):
            candidates = [
                c for c in self.registry.list()
                if c.command_id not in simulated_commands
                and c.requires.issubset(simulated_facts)
            ]
            if not candidates:
                break
            cmd = min(candidates, key=lambda c: priority.get(c.command_id, 1000))
            planned.append(cmd.command_id)
            simulated_commands.add(cmd.command_id)
            simulated_facts.update(cmd.produces)
        return planned


class AnalysisOrchestrator:
    """Stateful execution loop: command -> result -> state update -> re-plan."""

    def __init__(
        self,
        target_path: str,
        registry: Optional[AnalysisCommandRegistry] = None,
        planner: Optional[AnalysisPlanner] = None,
        objective: str = "general",
        investigation_target_rank: Optional[int] = None,
        investigation_max_iterations: int = 3,
        resume_state: Optional[Dict[str, Any]] = None,
        expected_sha256: Optional[str] = None,
        expected_size: Optional[int] = None,
        cancel_check: Optional[Callable[[], bool]] = None,
    ) -> None:
        if cancel_check is not None and not callable(cancel_check):
            raise ValueError("cancel_check must be callable")
        target_path = os.path.abspath(target_path)
        if not os.path.isfile(target_path):
            raise FileNotFoundError(f"Artifact not found: {target_path}")
        if (expected_sha256 is None) != (expected_size is None):
            raise ValueError("expected_sha256 and expected_size must be supplied together")
        if expected_sha256 is not None:
            if (
                not isinstance(expected_sha256, str)
                or len(expected_sha256) != 64
                or any(char not in "0123456789abcdefABCDEF" for char in expected_sha256)
            ):
                raise ValueError("expected_sha256 must be a 64-character hexadecimal digest")
            if (
                isinstance(expected_size, bool)
                or not isinstance(expected_size, int)
                or expected_size < 0
            ):
                raise ValueError("expected_size must be a non-negative integer")
            size = os.path.getsize(target_path)
            if size != expected_size:
                raise RuntimeError("target_size_changed_before_analysis")
            data = None
            target_sha256 = expected_sha256.lower()
        else:
            def check_preflight_cancelled() -> None:
                if cancel_check is not None and cancel_check():
                    raise AnalysisCancelled(
                        "cancelled_during_orchestrator_preflight_read"
                    )

            preflight_cancel = check_preflight_cancelled if cancel_check is not None else None
            if os.path.getsize(target_path) <= MAX_TARGET_CACHE_BYTES:
                data = _read_file_chunks(
                    target_path,
                    cancel_check=preflight_cancel,
                    max_bytes=MAX_TARGET_CACHE_BYTES,
                )
                size = len(data)
                target_sha256 = hashlib.sha256(data).hexdigest()
            else:
                data = None
                size, target_sha256 = _hash_file_chunks(
                    target_path,
                    cancel_check=preflight_cancel,
                )
        valid_objectives = {"general", "network", "persistence", "credential-access", "vulnerability-research"}
        if objective not in valid_objectives:
            raise ValueError(f"Unsupported analysis objective: {objective}")
        if investigation_target_rank is not None and (
            isinstance(investigation_target_rank, bool)
            or not isinstance(investigation_target_rank, int)
            or investigation_target_rank < 1
        ):
            raise ValueError("Investigation target rank must be a positive integer")
        if (
            isinstance(investigation_max_iterations, bool)
            or not isinstance(investigation_max_iterations, int)
            or investigation_max_iterations < 1
            or investigation_max_iterations > 5
        ):
            raise ValueError("Investigation max iterations must be an integer between 1 and 5")
        self.registry = registry or AnalysisCommandRegistry()
        self.planner = planner or AnalysisPlanner(self.registry)
        cached_data = data if data is not None and len(data) <= MAX_TARGET_CACHE_BYTES else None
        self.state = AnalysisState(
            target_path=target_path,
            sha256=target_sha256,
            size=size,
            objective=objective,
            investigation_target_rank=investigation_target_rank,
            investigation_max_iterations=investigation_max_iterations,
            _target_data=cached_data,
        )
        if resume_state is not None:
            self.state = AnalysisState.from_dict(
                resume_state, target_path=target_path,
                target_sha256=target_sha256, target_size=size,
                allowed_command_ids=set(self.registry._commands))
            self.state._target_data = cached_data
            if self.state.objective != objective:
                raise ValueError("Analysis checkpoint objective mismatch")

    def smart_query(self, query: str) -> Dict[str, Any]:
        """Run a read-only binary query against this session's verified snapshot."""
        if not isinstance(query, str):
            raise ValueError("query_must_be_string")
        state = self.state
        data = state.read_target_buffer()
        engine = BinaryIntelEngine(
            data,
            filepath=state.target_path,
            cancel_check=state.check_cancelled,
            extract_strings=False,
            read_range=state.read_target_range,
        )
        metadata = state.facts.get("metadata")
        if isinstance(metadata, dict):
            engine.metadata = metadata
            engine.format_name = str(
                metadata.get("detected_format", metadata.get("format", engine.format_name))
            )
        extracted = state.facts.get("strings")
        if isinstance(extracted, dict):
            engine.extracted_strings = extracted
        return asdict(engine.smart_query(query))

    def run(self, max_steps: int = 100, max_seconds: Optional[float] = None,
            checkpoint_callback: Optional[Callable[[Dict[str, Any]], None]] = None,
            command_event_callback: Optional[Callable[[Dict[str, Any]], None]] = None,
            max_command_failures: int = 3,
            cancel_check: Optional[Callable[[], bool]] = None,
            max_command_output_bytes: int = 16 * 1024 * 1024,
            max_command_cpu_seconds: float = 120.0,
            max_command_rss_bytes: Optional[int] = None,
            resource_budget_limits: Optional[Dict[str, Dict[str, int]]] = None) -> AnalysisState:
        if isinstance(max_steps, bool) or not isinstance(max_steps, int) or not 1 <= max_steps <= 1000:
            raise ValueError("max_steps must be an integer between 1 and 1000")
        if max_seconds is not None and (
            isinstance(max_seconds, bool)
            or not isinstance(max_seconds, (int, float))
            or not math.isfinite(float(max_seconds))
            or not 0.1 <= float(max_seconds) <= 3600.0
        ):
            raise ValueError("max_seconds must be between 0.1 and 3600 seconds")
        if (isinstance(max_command_failures, bool)
                or not isinstance(max_command_failures, int)
                or not 1 <= max_command_failures <= 10):
            raise ValueError("max_command_failures must be an integer between 1 and 10")
        if cancel_check is not None and not callable(cancel_check):
            raise ValueError("cancel_check must be callable")
        if (isinstance(max_command_output_bytes, bool)
                or not isinstance(max_command_output_bytes, int)
                or not 1 <= max_command_output_bytes <= 32 * 1024 * 1024):
            raise ValueError("max_command_output_bytes must be between 1 byte and 32 MiB")
        if (isinstance(max_command_cpu_seconds, bool)
                or not isinstance(max_command_cpu_seconds, (int, float))
                or not math.isfinite(float(max_command_cpu_seconds))
                or not 0.1 <= float(max_command_cpu_seconds) <= 600.0):
            raise ValueError("max_command_cpu_seconds must be between 0.1 and 600 seconds")
        if max_command_rss_bytes is not None:
            if (
                isinstance(max_command_rss_bytes, bool)
                or not isinstance(max_command_rss_bytes, int)
                or not 16 * 1024 * 1024 <= max_command_rss_bytes <= 64 * 1024 * 1024 * 1024
            ):
                raise ValueError("max_command_rss_bytes must be between 16 MiB and 64 GiB")
            if not AnalysisResourceBudget.rss_sampling_supported():
                raise ValueError("max_command_rss_bytes_requires_linux_proc_statm")
        if resource_budget_limits is None:
            budget_policies: Dict[str, Dict[str, int]] = {}
        else:
            if not isinstance(resource_budget_limits, dict):
                raise ValueError("resource_budget_limits must map command IDs to limit dictionaries")
            if any(not isinstance(command_id, str) for command_id in resource_budget_limits):
                raise ValueError("resource_budget_limits_command_ids_must_be_strings")
            unknown_commands = set(resource_budget_limits) - set(self.registry._commands)
            if unknown_commands:
                raise ValueError(
                    "resource_budget_limits_unknown_commands:" + ",".join(sorted(unknown_commands))
                )
            budget_policies = {}
            for command_id, limits in resource_budget_limits.items():
                if not isinstance(command_id, str) or not isinstance(limits, dict):
                    raise ValueError("resource_budget_limits_entries_must_be_command_id_dict_pairs")
                validated = AnalysisResourceBudget(limits=dict(limits))
                budget_policies[command_id] = dict(validated.limits)
        default_budget_limits = AnalysisResourceBudget().limits
        started_monotonic = time.monotonic()
        deadline = started_monotonic + float(max_seconds) if max_seconds is not None else None

        active_command_cpu_started: Optional[float] = None

        def should_cancel() -> bool:
            if deadline is not None and time.monotonic() >= deadline:
                return True
            if (
                active_command_cpu_started is not None
                and time.process_time() - active_command_cpu_started >= float(max_command_cpu_seconds)
            ):
                return True
            return bool(cancel_check()) if cancel_check is not None else False

        self.state._cancellation_check = should_cancel
        self.state.execution_started_at = time.time()
        self.state.stop_reason = None
        steps = 0
        while steps < max_steps:
            if len(self.state.failed_commands) >= max_command_failures:
                self.state.stop_reason = "command_failure_budget_exhausted"
                break
            if deadline is not None and time.monotonic() >= deadline:
                self.state.stop_reason = "time_budget_exhausted"
                break
            if cancel_check is not None and cancel_check():
                self.state.stop_reason = "cancelled_by_caller"
                break
            command = self.planner.next_command(self.state)
            if command is None:
                self.state.stop_reason = "no_runnable_commands"
                break
            started = time.time()
            risk = str(getattr(command, "risk", "") or "").strip().lower()
            if risk not in {"static", "read-only", "readonly"}:
                finished = time.time()
                error = f"Command risk is not authorized by static-only execution policy: {risk or 'unknown'}"
                self.state.failed_commands.append(command.command_id)
                self.state.policy_rejections.append({
                    "command_id": command.command_id,
                    "risk": risk or "unknown",
                    "reason": "risk_not_allowed",
                })
                self.state.results.append(CommandResult(
                    command_id=command.command_id,
                    status="BLOCKED",
                    started_at=started,
                    finished_at=finished,
                    duration_ms=round((finished - started) * 1000.0, 3),
                    produced=[],
                    facts={},
                    error=error,
                ))
                if checkpoint_callback is not None:
                    checkpoint_callback(self.state.to_dict())
                if command_event_callback is not None:
                    command_event_callback({
                        "type": "command_blocked",
                        "command_id": command.command_id,
                        "reason": "risk_not_allowed",
                        "risk": risk or "unknown",
                        "finished_at": finished,
                    })
                self.state.stop_reason = "policy_rejected_command"
                break
            attempt_id = uuid.uuid4().hex
            descriptor = command.to_dict()
            descriptor["replay_policy"] = command.replay_policy
            descriptor_sha256 = hashlib.sha256(json.dumps(
                descriptor, sort_keys=True, separators=(",", ":"),
                ensure_ascii=False, allow_nan=False,
            ).encode("utf-8")).hexdigest()
            if command_event_callback is not None:
                command_event_callback({
                    "type": "command_intent",
                    "attempt_id": attempt_id,
                    "command_id": command.command_id,
                    "replay_policy": command.replay_policy,
                    "descriptor_sha256": descriptor_sha256,
                    "started_at": started,
                })
            error_class = None
            active_command_cpu_started = time.process_time()
            command_budget = AnalysisResourceBudget(
                limits=dict(budget_policies.get(command.command_id, default_budget_limits))
            )
            self.state._resource_budget = command_budget
            self.state._max_observed_rss_bytes = max_command_rss_bytes
            command_budget.sample_process_rss()
            resource_metrics: Dict[str, Any] = {
                "wall_time_ms": None,
                "cpu_time_ms": None,
                "cpu_budget_seconds": float(max_command_cpu_seconds),
                "output_bytes": 0,
                "produced_fact_count": 0,
                "instruction_count": 0,
                "output_budget_bytes": max_command_output_bytes,
                "resource_budget": command_budget.snapshot(),
            }
            try:
                if command.isolated:
                    # Spawn receives a detached state snapshot. Open mappings,
                    # temp files, cancellation closures and cached target bytes
                    # stay in the parent; the worker reopens and revalidates the
                    # target by path/hash when it needs input.
                    worker_state = copy.copy(self.state)
                    worker_state._cancellation_check = None
                    worker_state._resource_budget = copy.deepcopy(command_budget)
                    worker_state._target_data = None
                    worker_state._target_snapshot_file = None
                    worker_state._target_mmap = None
                    worker_payload, worker_metrics = run_isolated_callable(
                        _execute_capability_in_worker,
                        command.runner,
                        worker_state,
                        limits=WorkerLimits(
                            cpu_seconds=max(1, int(math.ceil(float(max_command_cpu_seconds)))),
                            wall_seconds=float(max_command_cpu_seconds) + 30.0,
                            output_bytes=max_command_output_bytes,
                        ),
                        cancel_check=should_cancel,
                    )
                    if not isinstance(worker_payload, dict) or not isinstance(worker_payload.get("facts"), dict):
                        raise WorkerExecutionError("worker_fact_envelope_invalid")
                    facts = worker_payload["facts"]
                    budget_snapshot = worker_payload.get("resource_budget")
                    if budget_snapshot is not None:
                        if not isinstance(budget_snapshot, dict):
                            raise WorkerExecutionError("worker_resource_budget_envelope_invalid")
                        consumed = budget_snapshot.get("consumed")
                        if not isinstance(consumed, dict) or set(consumed) != set(command_budget.consumed):
                            raise WorkerExecutionError("worker_resource_budget_consumption_invalid")
                        if any(
                            isinstance(value, bool) or not isinstance(value, int) or value < 0
                            or value > command_budget.limits[name]
                            for name, value in consumed.items()
                        ):
                            raise WorkerExecutionError("worker_resource_budget_value_invalid")
                        command_budget.consumed.update(consumed)
                    state_updates = worker_payload.get("state_updates")
                    if not isinstance(state_updates, dict) or set(state_updates) != {
                        "format", "architecture", "entry_point"
                    }:
                        raise WorkerExecutionError("worker_state_update_envelope_invalid")
                    entry_point = state_updates["entry_point"]
                    if (
                        not isinstance(state_updates["format"], str)
                        or not isinstance(state_updates["architecture"], str)
                        or (
                            entry_point is not None
                            and (
                                isinstance(entry_point, bool)
                                or not isinstance(entry_point, (int, str))
                            )
                        )
                    ):
                        raise WorkerExecutionError("worker_state_update_value_invalid")
                    resource_metrics["worker"] = worker_metrics
                    worker_memory = worker_payload.get("memory_observation")
                    if not isinstance(worker_memory, dict):
                        raise WorkerExecutionError("worker_memory_observation_invalid")
                    if (
                        worker_memory.get("sampling_method") not in {
                            "linux_proc_statm_current_rss", "unavailable",
                            "proc_statm_unavailable",
                        }
                        or isinstance(worker_memory.get("sample_count"), bool)
                        or not isinstance(worker_memory.get("sample_count"), int)
                        or worker_memory.get("sample_count") < 0
                    ):
                        raise WorkerExecutionError("worker_memory_observation_value_invalid")
                    resource_metrics["memory_observation"] = worker_memory
                else:
                    facts = command.runner(self.state)  # type: ignore[misc]
                    if not isinstance(facts, dict):
                        raise TypeError("Analysis command must return a facts dictionary")
                self.state.check_memory_budget()
                encoded_facts = json.dumps(
                    facts, sort_keys=True, separators=(",", ":"),
                    ensure_ascii=False, allow_nan=False,
                ).encode("utf-8")
                resource_metrics["output_bytes"] = len(encoded_facts)
                self.state.consume_resource("allocation_bytes", len(encoded_facts))
                resource_metrics["produced_fact_count"] = len(facts)
                function_rows = facts.get("function_analyses", [])
                if isinstance(function_rows, list):
                    resource_metrics["instruction_count"] = sum(
                        int(row.get("instruction_count", 0))
                        for row in function_rows if isinstance(row, dict)
                        and isinstance(row.get("instruction_count", 0), int)
                        and not isinstance(row.get("instruction_count", 0), bool)
                        and row.get("instruction_count", 0) >= 0
                    )
                if len(encoded_facts) > max_command_output_bytes:
                    raise RuntimeError(
                        "command_output_budget_exceeded:"
                        f"{len(encoded_facts)}>{max_command_output_bytes}"
                    )
                missing_facts = set(command.produces) - set(facts)
                if missing_facts:
                    raise RuntimeError(
                        f"Command {command.command_id} did not produce declared facts: "
                        + ", ".join(sorted(missing_facts))
                    )
                self.state.add_facts(facts)
                if command.isolated:
                    self.state.format = state_updates["format"]
                    self.state.architecture = state_updates["architecture"]
                    self.state.entry_point = state_updates["entry_point"]
                self.state.completed_commands.append(command.command_id)
                status = "COMPLETED"
                error = None
            except WorkerCancelled as exc:
                if getattr(exc, "resource_metrics", None) is not None:
                    resource_metrics["worker"] = exc.resource_metrics
                status = "CANCELLED"
                error = str(exc)[:2000]
                facts = {}
                self.state.stop_reason = (
                    "time_budget_exhausted" if deadline is not None and time.monotonic() >= deadline
                    else "cancelled_by_caller"
                )
            except (WorkerResourceExceeded, WorkerTimedOut) as exc:
                if getattr(exc, "resource_metrics", None) is not None:
                    resource_metrics["worker"] = exc.resource_metrics
                error_class = type(exc).__name__
                status = "BUDGET_EXHAUSTED"
                error = str(exc)[:2000]
                facts = {}
                self.state.failed_commands.append(command.command_id)
                self.state.observations.append(
                    f"Command {command.command_id} exceeded an operating-system worker limit; "
                    "its partial facts were discarded and dependent commands remain blocked."
                )
            except WorkerExecutionError as exc:
                if getattr(exc, "resource_metrics", None) is not None:
                    resource_metrics["worker"] = exc.resource_metrics
                error_class = type(exc).__name__
                status = "FAILED"
                error = str(exc)[:2000]
                facts = {}
                self.state.failed_commands.append(command.command_id)
                self.state.observations.append(
                    f"Command {command.command_id} worker failed; its partial facts were discarded."
                )
            except ResourceBudgetExceeded as exc:
                error_class = type(exc).__name__
                status = "BUDGET_EXHAUSTED"
                error = str(exc)[:2000]
                facts = {}
                self.state.failed_commands.append(command.command_id)
                self.state.observations.append(
                    f"Command {command.command_id} exhausted a resource budget; "
                    "its partial facts were discarded and dependent commands remain blocked."
                )
            except AnalysisCancelled as exc:
                status = "CANCELLED"
                error = str(exc)[:2000]
                facts = {}
                if time.process_time() - active_command_cpu_started >= float(max_command_cpu_seconds):
                    self.state.stop_reason = "command_cpu_budget_exhausted"
                else:
                    self.state.stop_reason = (
                        "time_budget_exhausted" if deadline is not None and time.monotonic() >= deadline
                        else "cancelled_by_caller"
                    )
            except Exception as exc:
                error_class = type(exc).__name__
                status = "FAILED"
                error = f"{error_class}: {str(exc)}"[:2000]
                self.state.failed_commands.append(command.command_id)
                facts = {}
                self.state.observations.append(
                    f"Command {command.command_id} failed ({type(exc).__name__}); "
                    "its dependent commands remain blocked while independent analysis may continue."
                )
            finished = time.time()
            resource_metrics["wall_time_ms"] = round((finished - started) * 1000.0, 3)
            resource_metrics["cpu_time_ms"] = round(
                max(0.0, time.process_time() - active_command_cpu_started) * 1000.0, 3
            )
            command_budget.sample_process_rss()
            resource_metrics["resource_budget"] = command_budget.snapshot()
            if "memory_observation" not in resource_metrics:
                resource_metrics["memory_observation"] = command_budget.memory_snapshot(
                    observed_limit_bytes=max_command_rss_bytes
                )
            active_command_cpu_started = None
            self.state._resource_budget = None
            self.state._max_observed_rss_bytes = None
            self.state.results.append(CommandResult(
                command_id=command.command_id,
                status=status,
                started_at=started,
                finished_at=finished,
                duration_ms=round((finished - started) * 1000.0, 3),
                produced=sorted(facts.keys()),
                facts=facts,
                error=error,
                resource_metrics=resource_metrics,
            ))
            if checkpoint_callback is not None:
                checkpoint_callback(self.state.to_dict())
            if command_event_callback is not None:
                command_event_callback({
                    "type": "command_outcome",
                    "attempt_id": attempt_id,
                    "command_id": command.command_id,
                    "replay_policy": command.replay_policy,
                    "status": status,
                    "started_at": started,
                    "finished_at": finished,
                    "produced": sorted(facts.keys()),
                    "error_class": error_class,
                })
            steps += 1
            if status == "CANCELLED":
                # The command did not publish facts; a fresh run may safely replay it.
                break
            # Failed commands are quarantined and will not be selected again.
            # Continue with independent commands; missing facts block dependents.
            if status == "FAILED" and len(self.state.failed_commands) >= max_command_failures:
                self.state.stop_reason = "command_failure_budget_exhausted"
                break
        if self.state.stop_reason is None:
            if steps >= max_steps and self.planner.next_command(self.state) is not None:
                self.state.stop_reason = "max_steps_reached"
            else:
                self.state.stop_reason = "no_runnable_commands"
        self.state.execution_finished_at = time.time()
        if not self.state.has("context"):
            self.state.facts["context"] = self.state.context_packet()
        return self.state

    def close(self) -> None:
        """Release any private file-backed target snapshot owned by this run."""
        self.state.close_target_snapshot()

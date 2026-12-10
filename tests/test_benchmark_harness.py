import json
from types import SimpleNamespace

import pytest

from reverse_forge import benchmark_harness as harness


class _FakeState:
    def __init__(self, run_number):
        self.completed_commands = ["identify_binary", f"step_{run_number}"]
        self.failed_commands = []
        self.facts = {"functions": [{"name": "main"}], "metadata": {}}
        self.stop_reason = "no_runnable_commands"
        self.policy_rejections = []


def test_static_benchmark_records_first_warmup_and_measured_runs(tmp_path, monkeypatch):
    target = tmp_path / "fixture.bin"
    target.write_bytes(b"static fixture")
    calls = []

    class FakeOrchestrator:
        def __init__(self, path, objective):
            assert path == str(target.resolve())
            assert objective == "general"

        def run(self, max_steps):
            calls.append(max_steps)
            return _FakeState(len(calls))

    monkeypatch.setattr(harness, "AnalysisOrchestrator", FakeOrchestrator)
    report = harness.run_static_benchmark(
        str(target), trials=3, warmup_runs=2, max_steps=7
    )

    assert calls == [7] * 6
    assert report["overall_status"] == "completed"
    assert report["first_invocation"]["status"] == "completed"
    assert len(report["warmup_results"]) == 2
    assert len(report["repeated_runs"]) == 3
    assert report["repeated_run_summary"]["successful_trials"] == 3
    assert report["target"]["unchanged_during_run"] is True
    assert report["cache_conditions"]["os_page_cache"] == "uncontrolled"
    json.dumps(report, allow_nan=False)


@pytest.mark.parametrize(
    "kwargs",
    [
        {"trials": 0},
        {"trials": 31},
        {"trials": True},
        {"warmup_runs": -1},
        {"warmup_runs": 11},
        {"warmup_runs": False},
        {"max_steps": 0},
        {"max_steps": 1001},
        {"max_steps": True},
        {"objective": "dynamic-execution"},
    ],
)
def test_static_benchmark_rejects_invalid_bounds_and_objectives(tmp_path, kwargs):
    target = tmp_path / "fixture.bin"
    target.write_bytes(b"fixture")
    with pytest.raises(ValueError):
        harness.run_static_benchmark(str(target), **kwargs)


def test_static_benchmark_rejects_non_file_target(tmp_path):
    with pytest.raises((ValueError, IsADirectoryError)):
        harness.run_static_benchmark(str(tmp_path))


def test_static_benchmark_detects_target_mutation(tmp_path, monkeypatch):
    target = tmp_path / "fixture.bin"
    target.write_bytes(b"before")

    class MutatingOrchestrator:
        def __init__(self, path, objective):
            self.path = path

        def run(self, max_steps):
            target.write_bytes(b"after")
            return _FakeState(1)

    monkeypatch.setattr(harness, "AnalysisOrchestrator", MutatingOrchestrator)
    with pytest.raises(RuntimeError, match="changed during measurement"):
        harness.run_static_benchmark(str(target), trials=1, warmup_runs=0)


def test_percentile_uses_nearest_rank_and_empty_summary_is_empty():
    assert harness._percentile([1.0, 2.0, 3.0, 4.0], 0.95) == 4.0
    assert harness._summary([]) == {}


def test_static_benchmark_marks_step_budget_stop_as_partial(tmp_path, monkeypatch):
    target = tmp_path / "fixture.bin"
    target.write_bytes(b"fixture")

    class BudgetLimitedOrchestrator:
        def __init__(self, path, objective):
            pass

        def run(self, max_steps):
            state = _FakeState(1)
            state.stop_reason = "max_steps_reached"
            return state

    monkeypatch.setattr(harness, "AnalysisOrchestrator", BudgetLimitedOrchestrator)
    report = harness.run_static_benchmark(
        str(target), trials=1, warmup_runs=0, max_steps=1
    )
    assert report["overall_status"] == "partial"
    assert report["first_invocation"]["status"] == "partial"
    assert report["repeated_run_summary"]["partial_trials"] == 1


def test_static_benchmark_marks_policy_rejection_as_partial(tmp_path, monkeypatch):
    target = tmp_path / "fixture.bin"
    target.write_bytes(b"fixture")

    class PolicyRejectedOrchestrator:
        def __init__(self, path, objective):
            pass

        def run(self, max_steps):
            state = _FakeState(1)
            state.policy_rejections = [{"command_id": "unsafe"}]
            return state

    monkeypatch.setattr(harness, "AnalysisOrchestrator", PolicyRejectedOrchestrator)
    report = harness.run_static_benchmark(
        str(target), trials=1, warmup_runs=0, max_steps=10
    )
    assert report["overall_status"] == "partial"
    assert report["first_invocation"]["policy_rejection_count"] == 1

"""Evidence-integrity regression tests for the investigation workflow."""

import sys
import types
from types import SimpleNamespace

import reverse_forge.investigation_workflow as workflow


def test_stage5_does_not_claim_an_unproduced_execution_plan():
    state = SimpleNamespace(evidence={})
    engine = workflow.InvestigationWorkflowEngine.__new__(workflow.InvestigationWorkflowEngine)

    engine._run_stage5_dynamic_planning(state)

    evidence = next(iter(state.evidence.values()))
    assert evidence.confidence == 0.0
    assert "not integrated" in evidence.observation_summary.lower()
    assert "NOT_IMPLEMENTED" in evidence.raw_snippet
    assert evidence.address_va == ""


def test_stage7_does_not_analyze_a_hard_coded_instruction_trace():
    hypothesis = workflow.Hypothesis(
        hypothesis_id="h1",
        claim="Test claim",
        status=workflow.HypothesisStatus.UNTESTED,
    )
    state = SimpleNamespace(
        evidence={},
        hypotheses={"h1": hypothesis},
    )
    engine = workflow.InvestigationWorkflowEngine.__new__(workflow.InvestigationWorkflowEngine)

    engine._run_stage7_deeper_investigation(state)

    evidence = next(iter(state.evidence.values()))
    assert evidence.confidence == 0.0
    assert "NOT_IMPLEMENTED" in evidence.raw_snippet
    assert hypothesis.status is workflow.HypothesisStatus.INCONCLUSIVE
    assert hypothesis.supporting_evidence_ids == []


def test_stage8_does_not_turn_zero_heuristic_matches_into_a_clean_verdict(tmp_path, monkeypatch):
    target = tmp_path / "sample.bin"
    target.write_bytes(b"target")
    monkeypatch.setattr(
        workflow,
        "BinaryIntelEngine",
        lambda *_args, **_kwargs: SimpleNamespace(get_full_dossier=lambda: {"vulnerabilities": []}),
    )
    state = SimpleNamespace(
        spec=SimpleNamespace(target_artifact_path=str(target)),
        findings=[{"finding_id": "stale"}],
    )
    engine = workflow.InvestigationWorkflowEngine.__new__(workflow.InvestigationWorkflowEngine)

    engine._run_stage8_validation(state)

    assert state.findings == []


def test_stage6_empty_emulation_result_is_not_a_successful_one_step_run(tmp_path, monkeypatch):
    target = tmp_path / "sample.bin"
    target.write_bytes(b"target")

    class FakeVisor:
        def __init__(self, **_kwargs):
            pass

        def force_execute_function(self, _code):
            return SimpleNamespace(explored_paths=[], total_paths_explored=0)

    fake_module = types.ModuleType("reverse_forge.underconstrained_visor_engine")
    fake_module.UnderConstrainedMicroVisor = FakeVisor
    monkeypatch.setitem(sys.modules, "reverse_forge.underconstrained_visor_engine", fake_module)
    monkeypatch.setattr(
        workflow,
        "BinaryIntelEngine",
        lambda *_args, **_kwargs: SimpleNamespace(metadata={}),
    )
    monkeypatch.setattr(
        workflow.CorrelationEngine,
        "_resolve_disassembly_slice",
        staticmethod(lambda *_args, **_kwargs: (b"\x90", 0x1000)),
    )

    hypothesis = workflow.Hypothesis(
        hypothesis_id="h1",
        claim="Test claim",
        status=workflow.HypothesisStatus.UNTESTED,
    )
    state = SimpleNamespace(
        spec=SimpleNamespace(
            requires_hil_approval=False,
            target_artifact_path=str(target),
        ),
        target_sha256="",
        evidence={},
        hypotheses={"h1": hypothesis},
    )
    engine = workflow.InvestigationWorkflowEngine.__new__(workflow.InvestigationWorkflowEngine)

    engine._run_stage6_dynamic_execution(state)

    evidence = next(iter(state.evidence.values()))
    assert "no explored paths" in evidence.observation_summary.lower()
    assert "0 steps" in evidence.observation_summary.lower()
    assert "UNAVAILABLE" in evidence.raw_snippet
    assert evidence.confidence == 0.0
    assert hypothesis.status is workflow.HypothesisStatus.UNTESTED
    assert hypothesis.supporting_evidence_ids == []


def test_bounded_stage_prefix_records_partial_scope(tmp_path):
    target = tmp_path / "large-sample.bin"
    target.write_bytes(b"A" * 32)
    state = SimpleNamespace(
        spec=SimpleNamespace(target_artifact_path=str(target)),
        analysis_scopes={},
    )
    engine = workflow.InvestigationWorkflowEngine()

    data, scope = engine._read_stage_prefix(state, "stage2_recon", 8)

    assert data == b"A" * 8
    assert scope["mode"] == "prefix"
    assert scope["completeness"] == "bounded_partial"
    assert scope["bytes_read"] == 8
    assert scope["target_size_bytes"] == 32
    assert scope["truncated"] is True
    assert scope["coverage"] == "file_prefix_0x0_to_0x8"
    assert state.analysis_scopes["stage2_recon"] == scope


def test_bounded_stage_prefix_records_complete_scope(tmp_path):
    target = tmp_path / "small-sample.bin"
    target.write_bytes(b"ABCD")
    state = SimpleNamespace(
        spec=SimpleNamespace(target_artifact_path=str(target)),
        analysis_scopes={},
    )
    engine = workflow.InvestigationWorkflowEngine()

    data, scope = engine._read_stage_prefix(state, "stage2_recon", 8)

    assert data == b"ABCD"
    assert scope["mode"] == "complete"
    assert scope["completeness"] == "complete"
    assert scope["truncated"] is False
    assert scope["coverage"] == "entire_file"


def test_investigation_state_serializes_analysis_scopes(tmp_path):
    from reverse_forge.investigation_workflow import InvestigationState

    state = InvestigationState(
        investigation_id="inv_scope_test",
        spec=SimpleNamespace(
            target_artifact_path=str(tmp_path / "sample.bin"),
            to_dict=lambda: {},
        ),
        analysis_scopes={"stage2_recon": {"completeness": "bounded_partial"}},
    )

    assert state.to_dict()["analysis_scopes"]["stage2_recon"]["completeness"] == "bounded_partial"

from reverse_forge.pipeline import _stage8_summary


def test_stage8_does_not_claim_runtime_telemetry_when_no_trace_exists():
    summary = _stage8_summary(False, 0)
    assert "no runtime telemetry trace was supplied" in summary
    assert "runtime telemetry trace ingested" not in summary


def test_stage8_reports_zero_matches_when_trace_was_ingested():
    summary = _stage8_summary(True, 0)
    assert "runtime telemetry trace ingested with 0 correlated event(s)" in summary


def test_stage8_reports_correlated_event_count():
    summary = _stage8_summary(True, 3)
    assert "runtime telemetry trace ingested with 3 correlated event(s)" in summary

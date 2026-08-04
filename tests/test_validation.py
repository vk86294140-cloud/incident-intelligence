"""Tests for agent-output validation, grounding, and confidence calibration."""

from __future__ import annotations

from app.agents import analyze, blast_radius, root_cause
from app.anomaly import detect
from app.parser import parse_logs
from app.validation import (
    BlastRadiusOut,
    RootCauseOut,
    calibrate_confidence,
    ground_services,
    validate_agent_output,
)

FALLBACK = {"summary": "s", "likely_cause": "c", "confidence": "medium"}

LOGS = "\n".join(
    [
        "2026-03-01T10:00:00Z INFO checkout request ok status=200 latency_ms=42",
        "2026-03-01T10:00:01Z ERROR checkout upstream timeout status=500 latency_ms=3100",
        "2026-03-01T10:00:02Z ERROR checkout upstream timeout status=500 latency_ms=3400",
        "2026-03-01T10:00:03Z ERROR payments connection reset status=502 latency_ms=2900",
        "2026-03-01T10:00:04Z INFO checkout request ok status=200 latency_ms=51",
    ]
)


def test_valid_output_is_accepted_and_marked_as_model_sourced():
    out, trace = validate_agent_output(
        "root_cause", RootCauseOut, {"summary": "a", "likely_cause": "b"}, FALLBACK
    )
    assert trace.source == "model"
    assert out["likely_cause"] == "b"
    assert out["confidence"] == "medium"  # contract default


def test_missing_required_field_falls_back_and_names_the_field():
    out, trace = validate_agent_output("root_cause", RootCauseOut, {"summary": "a"}, FALLBACK)
    assert out == FALLBACK
    assert trace.source == "fallback"
    assert "likely_cause" in trace.notes[0]


def test_invalid_enum_value_falls_back():
    _, trace = validate_agent_output(
        "blast_radius",
        BlastRadiusOut,
        {"severity": "CATASTROPHE", "user_impact": "x", "affected_services": []},
        {},
    )
    assert trace.source == "fallback"


def test_non_object_output_falls_back():
    out, trace = validate_agent_output("root_cause", RootCauseOut, ["not", "a", "dict"], FALLBACK)
    assert out == FALLBACK
    assert "not a JSON object" in trace.notes[0]


def test_hallucinated_services_are_dropped_and_real_ones_kept():
    kept, dropped = ground_services(["checkout", "billing-v9"], ["checkout", "payments"])
    assert kept == ["checkout"]
    assert dropped == ["billing-v9"]


def test_service_matching_ignores_case_rather_than_crying_hallucination():
    kept, dropped = ground_services(["Checkout"], ["checkout"])
    assert kept == ["checkout"]
    assert dropped == []


def test_duplicate_service_claims_collapse():
    kept, _ = ground_services(["checkout", "checkout"], ["checkout"])
    assert kept == ["checkout"]


def test_confidence_is_capped_when_the_evidence_is_thin():
    level, notes = calibrate_confidence(
        "high", {"anomaly_count": 1, "error_count": 0, "server_error_count": 0}
    )
    assert level == "low"
    assert notes


def test_high_confidence_needs_a_hard_signal():
    level, _ = calibrate_confidence(
        "high", {"anomaly_count": 9, "error_count": 0, "server_error_count": 0}
    )
    assert level == "medium"


def test_strong_evidence_leaves_a_high_claim_alone():
    level, notes = calibrate_confidence(
        "high", {"anomaly_count": 9, "error_count": 6, "server_error_count": 4}
    )
    assert level == "high"
    assert notes == []


def test_calibration_never_raises_confidence():
    level, _ = calibrate_confidence(
        "low", {"anomaly_count": 20, "error_count": 20, "server_error_count": 20}
    )
    assert level == "low"


def test_unrecognised_confidence_is_normalised():
    level, notes = calibrate_confidence(
        "extremely sure", {"anomaly_count": 9, "error_count": 6, "server_error_count": 4}
    )
    assert level == "medium"
    assert "unrecognised" in notes[0]


def test_offline_pipeline_reports_a_trace_for_every_agent():
    records = parse_logs(LOGS)
    anomalies = detect(records, window=5)
    out = analyze(records, anomalies)
    agents_seen = {t.agent for t in out["traces"]}
    assert agents_seen == {"root_cause", "blast_radius", "remediation"}
    # With no API key the deterministic path runs, and the report should say so
    # rather than presenting heuristics as model analysis.
    assert all(t.source == "fallback" for t in out["traces"])


def test_agents_return_output_paired_with_a_trace():
    records = parse_logs(LOGS)
    evidence_out, trace = root_cause(
        {
            "total_lines": 5,
            "error_count": 3,
            "server_error_count": 3,
            "max_latency": 3400,
            "services": ["checkout", "payments"],
            "top_anomaly_lines": [r.raw for r in records[:3]],
            "anomaly_count": 3,
        }
    )
    assert evidence_out["confidence"] in {"high", "medium", "low"}
    assert trace.agent == "root_cause"

    br_out, br_trace = blast_radius(
        {
            "total_lines": 5,
            "error_count": 3,
            "server_error_count": 3,
            "max_latency": 3400,
            "services": ["checkout"],
            "top_anomaly_lines": [],
            "anomaly_count": 3,
        }
    )
    assert br_out["affected_services"] == ["checkout"]
    assert br_trace.agent == "blast_radius"

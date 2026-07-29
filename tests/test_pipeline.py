"""Offline tests — no API key needed (agents fall back to deterministic stubs)."""

from pathlib import Path

from fastapi.testclient import TestClient

from app import anomaly, parser
from app.agents import analyze
from app.main import app
from app.report import build_report

SAMPLE = (Path(__file__).resolve().parents[1] / "sample_logs" / "outage.log").read_text()


def test_parser_extracts_fields():
    records = parser.parse_logs(SAMPLE)
    assert len(records) > 20
    err = [r for r in records if r.level == "ERROR"]
    assert err and any(r.status == 500 for r in records)
    assert any(r.latency_ms and r.latency_ms > 3000 for r in records)


def test_anomaly_flags_the_outage_burst():
    records = parser.parse_logs(SAMPLE)
    anoms = anomaly.detect(records)
    assert len(anoms) >= 5
    # the 3000ms db timeouts must be flagged
    assert any("timeout" in a.raw.lower() for a in anoms)


def test_agents_return_three_sections_offline():
    records = parser.parse_logs(SAMPLE)
    anoms = anomaly.detect(records)
    out = analyze(records, anoms)
    assert {"root_cause", "blast_radius", "remediation"} <= set(out)
    assert out["provider"] == "offline-stub"
    assert out["blast_radius"]["severity"] in ("SEV1", "SEV2", "SEV3")


def test_report_is_well_formed():
    records = parser.parse_logs(SAMPLE)
    anoms = anomaly.detect(records)
    rep = build_report(records, anoms, analyze(records, anoms))
    assert rep.severity in ("SEV1", "SEV2", "SEV3", "NONE")
    assert "payments" in rep.affected_services
    assert rep.remediation_steps and rep.timeline


def test_api_analyze_endpoint():
    client = TestClient(app)
    assert client.get("/health").status_code == 200
    r = client.post("/analyze", json={"logs": SAMPLE, "window": 10})
    assert r.status_code == 200
    body = r.json()
    assert body["severity"] == "SEV1"
    assert len(body["anomalies"]) >= 5


def test_api_handles_clean_logs():
    client = TestClient(app)
    clean = "\n".join(
        f"2026-06-13T10:00:{i % 10}Z INFO service=api status=200 ok" for i in range(20)
    )
    r = client.post("/analyze", json={"logs": clean})
    assert r.status_code == 200

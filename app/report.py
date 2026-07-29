"""Assemble the final IncidentReport from anomalies + agent output."""

from __future__ import annotations

from .schema import Anomaly, IncidentReport, LogRecord


def _timeline(records: list[LogRecord], anomalies: list[Anomaly]) -> list[str]:
    by_line = {r.line_no: r for r in records}
    events: list[str] = []
    anom_lines = sorted(a.line_no for a in anomalies)
    for ln in (
        anom_lines[:1]
        + anom_lines[len(anom_lines) // 2 : len(anom_lines) // 2 + 1]
        + anom_lines[-1:]
    ):
        r = by_line.get(ln)
        if not r:
            continue
        ts = r.timestamp or f"line {r.line_no}"
        entry = f"{ts} — {r.message[:120]}"
        if entry not in events:
            events.append(entry)
    return events or ["No discrete timeline events extracted."]


def build_report(
    records: list[LogRecord], anomalies: list[Anomaly], agent_out: dict
) -> IncidentReport:
    rc = agent_out["root_cause"]
    br = agent_out["blast_radius"]
    rm = agent_out["remediation"]
    severity = br.get("severity", "NONE")
    services = br.get("affected_services") or ["unknown"]
    title = (
        f"{severity}: degradation in {services[0]}"
        if services and severity != "NONE"
        else "No active incident detected"
    )
    return IncidentReport(
        severity=severity,
        title=title,
        summary=rc.get("summary", ""),
        likely_cause=rc.get("likely_cause", ""),
        affected_services=services,
        user_impact=br.get("user_impact", ""),
        remediation_steps=rm.get("steps", []),
        timeline=_timeline(records, anomalies),
        anomalies=anomalies[:25],
        llm_provider=agent_out.get("provider", "offline-stub"),
    )

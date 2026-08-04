"""Parallel incident-analysis agents.

Three specialist agents run concurrently over the same evidence:
  - root_cause   -> what broke and why
  - blast_radius -> who/what is affected + severity
  - remediation  -> concrete next steps

Each agent asks Claude for strict JSON; if there's no API key (or the call
fails / returns junk), it falls back to a deterministic heuristic built from the
parsed evidence, so output is always well-formed and the demo runs offline.
"""

from __future__ import annotations

from collections import Counter
from concurrent.futures import ThreadPoolExecutor

from . import llm
from .schema import Anomaly, LogRecord
from .validation import (
    AgentTrace,
    BlastRadiusOut,
    RemediationOut,
    RootCauseOut,
    calibrate_confidence,
    ground_services,
    validate_agent_output,
)


def build_evidence(records: list[LogRecord], anomalies: list[Anomaly]) -> dict:
    services = Counter(r.service for r in records if r.service)
    errors = [r for r in records if r.level in ("ERROR", "CRITICAL")]
    server_errs = [r for r in records if r.status and 500 <= r.status <= 599]
    lats = [r.latency_ms for r in records if r.latency_ms is not None]
    top_lines = [a.raw for a in anomalies[:12]]
    return {
        "total_lines": len(records),
        "error_count": len(errors),
        "server_error_count": len(server_errs),
        "max_latency": max(lats) if lats else 0,
        "services": [s for s, _ in services.most_common(6)],
        "top_anomaly_lines": top_lines,
        "anomaly_count": len(anomalies),
    }


def _evidence_text(ev: dict) -> str:
    return (
        f"Total log lines: {ev['total_lines']}\n"
        f"Errors: {ev['error_count']} | 5xx responses: {ev['server_error_count']} | "
        f"Max latency: {ev['max_latency']}ms | Anomalies flagged: {ev['anomaly_count']}\n"
        f"Services seen: {', '.join(ev['services']) or 'unknown'}\n"
        f"Most anomalous lines:\n" + "\n".join(f"  {line}" for line in ev["top_anomaly_lines"])
    )


def _severity(ev: dict) -> str:
    if ev["server_error_count"] >= 5 or ev["error_count"] >= 10:
        return "SEV1"
    if ev["error_count"] >= 3 or ev["server_error_count"] >= 1:
        return "SEV2"
    if ev["anomaly_count"] > 0:
        return "SEV3"
    return "NONE"


# ── individual agents ────────────────────────────────────────────────────────


def _agent(
    name: str,
    contract: type,
    prompt: str,
    fallback: dict,
) -> tuple[dict, AgentTrace]:
    """Run one agent, then insist its answer holds the agreed shape.

    Anything that parses as JSON used to be accepted here. It isn't any more:
    output that fails the contract is discarded in favour of the deterministic
    heuristic, and the reason is recorded rather than swallowed.
    """
    text = llm.complete(prompt)
    if not text:
        return fallback, AgentTrace(agent=name, source="fallback", notes=["no model output"])
    try:
        data = llm.extract_json(text)
    except Exception as exc:  # noqa: BLE001 - any parse failure means fall back
        return fallback, AgentTrace(
            agent=name, source="fallback", notes=[f"model output was not JSON ({exc})"]
        )
    return validate_agent_output(name, contract, data, fallback)


def root_cause(ev: dict) -> tuple[dict, AgentTrace]:
    prompt = (
        "You are an SRE doing incident root-cause analysis. From the evidence, "
        'respond with ONLY JSON: {"summary": str, "likely_cause": str, '
        '"confidence": "high|medium|low"}.\n\n' + _evidence_text(ev)
    )
    blob = " ".join(ev["top_anomaly_lines"]).lower()
    if "timeout" in blob or "latency" in blob or ev["max_latency"] > 1000:
        cause = (
            "Downstream dependency latency/timeouts (likely DB or upstream "
            "service) degrading requests."
        )
    elif ev["server_error_count"]:
        cause = "Service returning 5xx errors — unhandled exceptions or a failing dependency."
    elif ev["error_count"]:
        cause = "Elevated application error rate concentrated in a short window."
    else:
        cause = "No strong failure signal; review flagged anomalies."
    fallback = {
        "summary": f"{ev['error_count']} errors and {ev['server_error_count']} 5xx responses "
        f"across {ev['total_lines']} lines, peaking in flagged windows.",
        "likely_cause": cause,
        "confidence": "high" if ev["server_error_count"] or ev["max_latency"] > 1000 else "medium",
    }
    out, trace = _agent("root_cause", RootCauseOut, prompt, fallback)
    # Confidence is a property of the evidence, not of the model's mood.
    level, notes = calibrate_confidence(str(out.get("confidence", "medium")), ev)
    out["confidence"] = level
    trace.notes.extend(notes)
    return out, trace


def blast_radius(ev: dict) -> tuple[dict, AgentTrace]:
    prompt = (
        "You are an SRE assessing incident blast radius. Respond with ONLY JSON: "
        '{"affected_services": [str], "severity": "SEV1|SEV2|SEV3", '
        '"user_impact": str}.\n\n' + _evidence_text(ev)
    )
    fallback = {
        "affected_services": ev["services"] or ["unknown"],
        "severity": _severity(ev),
        "user_impact": (
            "Users likely seeing failed requests / elevated latency on the affected services."
            if ev["error_count"] or ev["server_error_count"]
            else "Minimal user-facing impact detected."
        ),
    }
    out, trace = _agent("blast_radius", BlastRadiusOut, prompt, fallback)
    # A service the logs never mention cannot be affected by this incident.
    kept, dropped = ground_services(out.get("affected_services", []), ev["services"])
    if dropped:
        trace.notes.append(
            f"dropped {len(dropped)} service(s) absent from the logs: {', '.join(dropped)}"
        )
    out["affected_services"] = kept or ev["services"] or ["unknown"]
    return out, trace


def remediation(ev: dict) -> tuple[dict, AgentTrace]:
    prompt = (
        "You are an SRE writing remediation steps. Respond with ONLY JSON: "
        '{"steps": [str], "runbook": str}.\n\n' + _evidence_text(ev)
    )
    steps = []
    if ev["max_latency"] > 1000 or "timeout" in " ".join(ev["top_anomaly_lines"]).lower():
        steps += [
            "Check downstream/DB health and connection pool saturation",
            "Roll back or feature-flag the most recent deploy if timing correlates",
        ]
    if ev["server_error_count"]:
        steps += [
            "Inspect 5xx stack traces for the failing endpoint",
            "Scale out or restart unhealthy instances",
        ]
    steps += [
        "Verify recovery via error-rate and latency dashboards",
        "Open an incident channel and assign an IC if SEV1/SEV2",
    ]
    fallback = {
        "steps": steps,
        "runbook": (
            "Triage -> isolate failing service -> mitigate (rollback/scale) "
            "-> verify -> post-mortem."
        ),
    }
    return _agent("remediation", RemediationOut, prompt, fallback)


def analyze(records: list[LogRecord], anomalies: list[Anomaly]) -> dict:
    ev = build_evidence(records, anomalies)
    with ThreadPoolExecutor(max_workers=3) as pool:
        f_rc = pool.submit(root_cause, ev)
        f_br = pool.submit(blast_radius, ev)
        f_rm = pool.submit(remediation, ev)
        (rc, rc_trace), (br, br_trace), (rm, rm_trace) = (
            f_rc.result(),
            f_br.result(),
            f_rm.result(),
        )
    return {
        "root_cause": rc,
        "blast_radius": br,
        "remediation": rm,
        "evidence": ev,
        "traces": [rc_trace, br_trace, rm_trace],
        "provider": "anthropic" if llm.have_key() else "offline-stub",
    }

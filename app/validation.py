"""Contracts for agent output, and the grounding checks behind them.

The agents ask Claude for strict JSON and, until now, accepted anything that
parsed as a dict. That is the failure mode that makes LLM incident tooling
untrustworthy: the model returns a fluent report naming a service that never
appears in the logs, or omits `severity` entirely, and the pipeline forwards it
to an on-call engineer at 3am with the same confidence as a grounded answer.

Two layers here:

  1. **Shape.** Each agent declares a Pydantic contract. Output that doesn't
     validate is rejected outright and the deterministic heuristic runs
     instead - a correct boring answer beats a malformed interesting one.

  2. **Grounding.** Shape-valid output can still be invented. Service names are
     checked against the services actually observed in the logs, and anything
     unseen is dropped rather than reported.

Every rejection is recorded rather than swallowed, so the API response can say
which agent fell back and why. An operator who can see that root-cause analysis
came from the heuristic - and that two hallucinated service names were removed
- can calibrate how much to trust the rest.
"""

from __future__ import annotations

from typing import Any, Literal

from pydantic import BaseModel, Field, ValidationError

SEVERITIES = ("SEV1", "SEV2", "SEV3", "NONE")
CONFIDENCES = ("high", "medium", "low")

# Below this many flagged anomalies there is not enough evidence to justify a
# confident story, whatever the model asserts about itself.
THIN_EVIDENCE_ANOMALIES = 3


class RootCauseOut(BaseModel):
    summary: str = Field(..., min_length=1)
    likely_cause: str = Field(..., min_length=1)
    confidence: Literal["high", "medium", "low"] = "medium"


class BlastRadiusOut(BaseModel):
    affected_services: list[str] = Field(default_factory=list)
    severity: Literal["SEV1", "SEV2", "SEV3", "NONE"]
    user_impact: str = Field(..., min_length=1)


class RemediationOut(BaseModel):
    steps: list[str] = Field(..., min_length=1)
    runbook: str = ""


class AgentTrace(BaseModel):
    """Why an agent's answer looks the way it does."""

    agent: str
    source: Literal["model", "fallback"]
    notes: list[str] = Field(default_factory=list)


def validate_agent_output(
    agent: str,
    contract: type[BaseModel],
    candidate: Any,
    fallback: dict[str, Any],
) -> tuple[dict[str, Any], AgentTrace]:
    """Return usable agent output plus a trace of how it was obtained."""
    if candidate is None:
        return fallback, AgentTrace(agent=agent, source="fallback", notes=["no model output"])
    if not isinstance(candidate, dict):
        return fallback, AgentTrace(
            agent=agent, source="fallback", notes=["model output was not a JSON object"]
        )
    try:
        validated = contract.model_validate(candidate)
    except ValidationError as exc:
        fields = sorted({str(err["loc"][0]) for err in exc.errors() if err["loc"]})
        note = f"model output failed the {agent} contract"
        if fields:
            note += f" ({', '.join(fields)})"
        return fallback, AgentTrace(agent=agent, source="fallback", notes=[note])
    return validated.model_dump(), AgentTrace(agent=agent, source="model")


def ground_services(claimed: list[str], observed: list[str]) -> tuple[list[str], list[str]]:
    """Keep only service names the logs actually contain.

    Matching is case-insensitive because models routinely title-case a service
    name that appears lowercase in logs, and dropping `Checkout` when the logs
    say `checkout` would be a false alarm about hallucination.
    """
    by_lower = {s.lower(): s for s in observed}
    kept: list[str] = []
    dropped: list[str] = []
    for name in claimed:
        match = by_lower.get(str(name).strip().lower())
        if match and match not in kept:
            kept.append(match)
        elif not match:
            dropped.append(str(name))
    return kept, dropped


def calibrate_confidence(claimed: str, evidence: dict[str, Any]) -> tuple[str, list[str]]:
    """Downgrade self-reported confidence that the evidence does not support.

    A model asked to rate its own confidence will say "high" for a plausible
    story built on two log lines. Confidence here is a property of the
    evidence, so the claim is capped by what was actually observed - and the
    cap is only ever downward: thin evidence cannot make an answer *more*
    trustworthy.
    """
    notes: list[str] = []
    level = claimed if claimed in CONFIDENCES else "medium"
    if claimed not in CONFIDENCES:
        notes.append(f"unrecognised confidence {claimed!r}; treated as medium")

    anomalies = int(evidence.get("anomaly_count", 0))
    hard_signal = int(evidence.get("server_error_count", 0)) or int(evidence.get("error_count", 0))

    if anomalies < THIN_EVIDENCE_ANOMALIES and not hard_signal and level != "low":
        notes.append(
            f"confidence capped at low: only {anomalies} anomalies and no error/5xx signal"
        )
        level = "low"
    elif level == "high" and not hard_signal:
        notes.append("confidence capped at medium: no errors or 5xx responses in the window")
        level = "medium"
    return level, notes

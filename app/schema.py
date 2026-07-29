"""Typed models for the incident-intelligence pipeline."""

from __future__ import annotations

from pydantic import BaseModel


class LogRecord(BaseModel):
    line_no: int
    raw: str
    timestamp: str | None = None
    level: str = "INFO"
    service: str | None = None
    latency_ms: int | None = None
    status: int | None = None
    message: str = ""


class Anomaly(BaseModel):
    line_no: int
    raw: str
    score: float  # higher = more anomalous
    signals: list[str]  # why it was flagged


class IncidentReport(BaseModel):
    severity: str  # SEV1 | SEV2 | SEV3 | NONE
    title: str
    summary: str
    likely_cause: str
    affected_services: list[str]
    user_impact: str
    remediation_steps: list[str]
    timeline: list[str]
    anomalies: list[Anomaly]
    llm_provider: str  # "anthropic" or "offline-stub"


class AnalyzeRequest(BaseModel):
    logs: str
    window: int = 10  # lines per analysis window

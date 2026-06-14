"""Typed models for the incident-intelligence pipeline."""

from __future__ import annotations

from typing import List, Optional

from pydantic import BaseModel


class LogRecord(BaseModel):
    line_no: int
    raw: str
    timestamp: Optional[str] = None
    level: str = "INFO"
    service: Optional[str] = None
    latency_ms: Optional[int] = None
    status: Optional[int] = None
    message: str = ""


class Anomaly(BaseModel):
    line_no: int
    raw: str
    score: float                 # higher = more anomalous
    signals: List[str]           # why it was flagged


class IncidentReport(BaseModel):
    severity: str                # SEV1 | SEV2 | SEV3 | NONE
    title: str
    summary: str
    likely_cause: str
    affected_services: List[str]
    user_impact: str
    remediation_steps: List[str]
    timeline: List[str]
    anomalies: List[Anomaly]
    llm_provider: str            # "anthropic" or "offline-stub"


class AnalyzeRequest(BaseModel):
    logs: str
    window: int = 10             # lines per analysis window

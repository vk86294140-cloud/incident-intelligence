"""FastAPI service: logs in -> anomalies + LLM incident report out, plus a UI."""

from __future__ import annotations

from pathlib import Path

from fastapi import FastAPI, UploadFile
from fastapi.responses import FileResponse

from . import agents, anomaly, llm, parser, report, stats
from .schema import AnalyzeRequest, IncidentReport

app = FastAPI(
    title="Incident Intelligence",
    version="1.0.0",
    description="Paste logs -> anomaly detection (Isolation Forest) -> parallel "
    "LLM agents -> a root-cause / blast-radius / remediation report.",
)

ROOT = Path(__file__).resolve().parents[1]


def _run(logs: str, window: int) -> IncidentReport:
    records = parser.parse_logs(logs)
    anomalies = anomaly.detect(records, window=window)
    agent_out = agents.analyze(records, anomalies)
    return report.build_report(records, anomalies, agent_out)


@app.get("/health")
def health() -> dict:
    return {
        "status": "ok",
        "version": "1.0.0",
        "llm": "anthropic" if llm.have_key() else "offline-stub",
    }


@app.post("/analyze", response_model=IncidentReport)
def analyze(req: AnalyzeRequest) -> IncidentReport:
    return _run(req.logs, req.window)


@app.post("/analyze/file", response_model=IncidentReport)
async def analyze_file(file: UploadFile, window: int = 10) -> IncidentReport:
    data = (await file.read()).decode("utf-8", errors="replace")
    return _run(data, window)


@app.post("/stats")
def stats_endpoint(req: AnalyzeRequest) -> dict:
    """Instant, LLM-free triage metrics: error rate, 5xx volume, latency
    percentiles, and the noisiest services — no API key required."""
    return stats.summarize(parser.parse_logs(req.logs))


@app.get("/sample")
def sample() -> dict:
    p = ROOT / "sample_logs" / "outage.log"
    return {"logs": p.read_text(encoding="utf-8") if p.exists() else ""}


@app.get("/")
def index() -> FileResponse:
    return FileResponse(ROOT / "web" / "index.html")

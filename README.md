# Incident Intelligence

**Paste production logs → get a root cause, blast radius, and remediation plan.**
Unsupervised anomaly detection (Isolation Forest) flags what broke; three LLM
agents run in parallel to explain *why*, *who's affected*, and *what to do next*.

Built for the on-call engineer's worst 3 a.m. moment: a wall of logs and no idea
where to look.

```
logs ──▶ parser ──▶ anomaly detection ──▶  ┌─ root-cause agent ─┐
                    (Isolation Forest)     ├─ blast-radius agent ─┤──▶ incident report
                                           └─ remediation agent ──┘
```

## Why it exists

Dashboards tell you *something* is wrong. They don't tell you **what broke, how
bad it is, and what to do**. This turns a raw log stream into a structured
incident report a human can act on in seconds — the same loop (detect →
summarize → remediate) that powers modern AIOps at Datadog / PagerDuty / Grafana.

## What it does

1. **Parse** — tolerant parser turns messy logs into structured records
   (timestamp, level, service, latency, status), no fixed schema required.
2. **Detect** — per-line rules (ERROR/5xx/latency outliers) **plus** a windowed
   **Isolation Forest** over `[error_rate, warn_rate, 5xx_rate, avg/max latency]`
   to catch error *bursts* no single line reveals. Unsupervised — no training data.
3. **Explain** — three specialist LLM agents run **concurrently**:
   - `root_cause` — what failed and the likely cause
   - `blast_radius` — affected services, severity (SEV1–3), user impact
   - `remediation` — concrete, ordered next steps + a runbook line
4. **Report** — severity, timeline, anomalies, and the agent findings, in a
   clean web UI (and as JSON from the API).

## Runs with zero API keys

Every LLM call has a **deterministic offline fallback** built from the parsed
evidence, so the app, the demo, and the test suite all run with **no key at
all**. Set `ANTHROPIC_API_KEY` to switch the agents to Claude for richer output.

## Quickstart

```bash
pip install -r requirements.txt
uvicorn app.main:app --reload
# open http://localhost:8000  → "Load sample outage" → "Analyze incident"
```

With Docker:

```bash
docker build -t incident-intelligence .
docker run -p 8000:8000 -e ANTHROPIC_API_KEY=$ANTHROPIC_API_KEY incident-intelligence
```

Use Claude instead of the offline stub:

```bash
export ANTHROPIC_API_KEY=sk-ant-...
uvicorn app.main:app
```

## API

| Method | Path | Body | Returns |
|--------|------|------|---------|
| POST | `/analyze` | `{"logs": "...", "window": 10}` | `IncidentReport` JSON |
| POST | `/analyze/file` | multipart file upload | `IncidentReport` JSON |
| POST | `/stats` | `{"logs": "..."}` | triage metrics JSON (no LLM) |
| GET | `/sample` | — | the bundled sample outage |
| GET | `/health` | — | status + which LLM engine is active |

`/stats` is the cheap first look: error rate, 5xx volume, latency p50/p95/max,
and the noisiest services, computed straight from the parsed logs with no API
key and no model call — for dashboards or a Slack bot that needs numbers
instantly, before the full LLM report is ready.

```bash
curl -s localhost:8000/analyze -H 'content-type: application/json' \
  -d "{\"logs\": \"$(cat sample_logs/outage.log | sed 's/\"/\\\"/g')\"}" | jq .severity
# "SEV1"
```

## Tech

Python · FastAPI · scikit-learn (Isolation Forest) · Anthropic Claude ·
concurrent agents (`ThreadPoolExecutor`) · Docker · GitHub Actions CI · pytest.

## Project layout

```
app/
  parser.py    tolerant log → structured records
  anomaly.py   per-line rules + windowed Isolation Forest
  agents.py    3 parallel LLM agents (+ offline fallbacks)
  llm.py       Claude client with zero-key fallback
  report.py    assembles the IncidentReport
  main.py      FastAPI app + UI
web/index.html single-file dashboard
tests/         offline test suite (6 tests, no key needed)
```

## Tests

```bash
python -m pytest -q      # 6 passed
```

CI runs the suite and a Docker build on every push.

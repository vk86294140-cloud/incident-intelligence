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
4. **Validate** — every agent answer must hold a declared Pydantic contract,
   and every service it names must appear in the logs. Output that fails is
   discarded in favour of the deterministic heuristic, and the reason is
   reported rather than swallowed. See [Trusting the report](#trusting-the-report).
5. **Report** — severity, timeline, anomalies, agent findings, an
   evidence-calibrated confidence level, and a per-agent trace of how each
   section was produced — in a clean web UI (and as JSON from the API).

## Trusting the report

The failure mode that makes LLM incident tooling useless isn't a crash. It's a
fluent report naming a service that never appears in the logs, handed to an
on-call engineer at 3am with exactly the same confidence as a grounded answer.

Three checks stand between the model and the report:

- **Shape.** Each agent declares a Pydantic contract (`app/validation.py`).
  Output missing `likely_cause`, or inventing a severity of `CATASTROPHE`, is
  rejected — a correct boring answer beats a malformed interesting one.
- **Grounding.** Claimed `affected_services` are checked against the services
  actually observed in the logs; anything unseen is dropped and counted.
  Matching is case-insensitive, so `Checkout` vs `checkout` isn't mistaken for
  a hallucination.
- **Calibration.** Self-reported confidence is capped by the evidence. A model
  asked to rate itself will say "high" for a plausible story built on two log
  lines; with no error/5xx signal and fewer than three anomalies, that becomes
  `low`. The cap only ever moves downward — thin evidence cannot make an
  answer more trustworthy.

Every intervention is visible in the response:

```json
{
  "severity": "SEV1",
  "confidence": "high",
  "agent_traces": [
    {"agent": "root_cause", "source": "model", "notes": []},
    {"agent": "blast_radius", "source": "model",
     "notes": ["dropped 1 service(s) absent from the logs: billing-v9"]},
    {"agent": "remediation", "source": "fallback",
     "notes": ["model output failed the remediation contract (steps)"]}
  ]
}
```

An operator who can see that remediation came from the heuristic, and that a
hallucinated service was removed, can calibrate how much of the rest to trust.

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
  validation.py agent contracts, service grounding, confidence calibration
  llm.py       Claude client with zero-key fallback
  report.py    assembles the IncidentReport
  main.py      FastAPI app + UI
web/index.html single-file dashboard
tests/         offline test suite (29 tests, no key needed)
```

## Tests

```bash
python -m pytest -q      # 6 passed
```

CI runs the suite and a Docker build on every push.

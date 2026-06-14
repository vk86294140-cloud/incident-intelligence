# Demo

> Run it: `uvicorn app.main:app --reload` → http://localhost:8000 →
> **Load sample outage** → **Analyze incident**.

Add a screen recording here once you run it locally (drag a GIF into `docs/`
and reference it): `![demo](demo.gif)`.

## What the bundled sample shows

`sample_logs/outage.log` is a 28-line payments outage: healthy traffic, then a
DB slow-query → 3 s timeouts → 5xx cascade into `checkout` and `gateway` →
connection-pool exhaustion → recovery.

Running it through the pipeline (offline, no API key) produces:

```json
{
  "severity": "SEV1",
  "title": "SEV1: degradation in payments",
  "summary": "9 errors and 10 5xx responses across 28 lines, peaking in flagged windows.",
  "likely_cause": "Downstream dependency latency/timeouts (likely DB or upstream service) degrading requests.",
  "affected_services": ["payments", "gateway", "checkout"],
  "user_impact": "Users likely seeing failed requests / elevated latency on the affected services.",
  "remediation_steps": [
    "Check downstream/DB health and connection pool saturation",
    "Roll back or feature-flag the most recent deploy if timing correlates",
    "Inspect 5xx stack traces for the failing endpoint",
    "Scale out or restart unhealthy instances",
    "Verify recovery via error-rate and latency dashboards",
    "Open an incident channel and assign an IC if SEV1/SEV2"
  ],
  "timeline": [
    "10:00:13Z — ERROR payments db timeout after 3000ms on charge",
    "10:00:18Z — CRITICAL payments all db connections saturated, shedding load",
    "10:00:23Z — INFO payments db pool recovering"
  ],
  "llm_provider": "offline-stub"
}
```

With `ANTHROPIC_API_KEY` set, `llm_provider` becomes `anthropic` and the three
agents return richer, free-form analysis instead of the deterministic fallback.

The anomaly detector flags the 3 s DB timeouts, the 500/502/503 cascade, and the
error-burst windows — while leaving the healthy traffic before and after untouched.

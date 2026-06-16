"""Fast, LLM-free log statistics for instant triage.

The /analyze pipeline calls three LLM agents and is the right tool when you need
a written incident report. But the first question on-call asks is cheaper than
that: "how bad, and which service?". This module answers it in microseconds from
the parsed records alone — no API key, no network — so a dashboard or a Slack
bot can show error rate, 5xx volume, latency percentiles, and the noisiest
services before the LLM report is even ready.
"""

from __future__ import annotations

from collections import Counter
from typing import Dict, List

from .schema import LogRecord

_ERROR_LEVELS = {"ERROR", "CRITICAL"}


def _percentile(values: List[int], pct: float) -> int:
    """Nearest-rank percentile. Returns 0 for an empty series."""
    if not values:
        return 0
    ordered = sorted(values)
    rank = max(0, min(len(ordered) - 1, round(pct / 100 * len(ordered) + 0.5) - 1))
    return int(ordered[rank])


def summarize(records: List[LogRecord]) -> Dict:
    """Aggregate parsed log records into a triage summary."""
    total = len(records)
    levels = Counter(r.level for r in records)
    errors = sum(levels[lvl] for lvl in _ERROR_LEVELS)
    server_errors = sum(1 for r in records if r.status and 500 <= r.status < 600)
    latencies = [r.latency_ms for r in records if r.latency_ms is not None]

    # Errors grouped by service — the single most useful triage signal.
    errors_by_service: Counter = Counter()
    for r in records:
        if r.level in _ERROR_LEVELS or (r.status and r.status >= 500):
            errors_by_service[r.service or "unknown"] += 1

    return {
        "total_lines": total,
        "by_level": dict(levels),
        "error_count": errors,
        "error_rate": round(errors / total, 4) if total else 0.0,
        "server_error_count": server_errors,
        "server_error_rate": round(server_errors / total, 4) if total else 0.0,
        "latency_ms": {
            "count": len(latencies),
            "p50": _percentile(latencies, 50),
            "p95": _percentile(latencies, 95),
            "max": max(latencies) if latencies else 0,
        },
        "top_error_services": [
            {"service": svc, "errors": n} for svc, n in errors_by_service.most_common(5)
        ],
    }

"""Detector behaviour: what it must flag, and what it must leave alone.

The second half matters as much as the first. An on-call tool that reports an
incident on a healthy log trains its readers to ignore it.
"""

from __future__ import annotations

from app.anomaly import _latency_outlier_threshold, detect
from app.parser import parse_logs
from app.schema import LogRecord


def _log(level: str, latency: int, status: int, i: int) -> str:
    return (
        f"2026-06-13T10:{i // 60:02d}:{i % 60:02d}Z {level} "
        f"service=api latency_ms={latency} status={status} msg=request"
    )


def _records(latencies: list[int]) -> list[LogRecord]:
    return [
        LogRecord(line_no=i, raw="", level="INFO", latency_ms=v)
        for i, v in enumerate(latencies)
    ]


# -- false positives ------------------------------------------------------


def test_a_healthy_log_reports_nothing():
    text = "\n".join(_log("INFO", 100 + i % 7, 200, i) for i in range(120))

    assert detect(parse_logs(text)) == []


def test_routine_warn_noise_is_not_an_incident():
    """Regression: contamination was pinned at 0.25, which asserts that a
    quarter of any log is anomalous. The model then satisfied that assertion,
    manufacturing three incidents from a service that was entirely healthy.
    """
    text = "\n".join(
        _log("WARN" if i % 10 == 0 else "INFO", 100 + i % 7, 200, i) for i in range(120)
    )

    assert detect(parse_logs(text)) == []


def test_an_unusually_quiet_window_is_not_an_incident():
    """IsolationForest is symmetric -- it isolates whatever is unusual in either
    direction. A window that is calmer than the rest is just as isolated as one
    that is on fire, and reporting it would be nonsense."""
    lines = [_log("ERROR", 100, 500, i) for i in range(80)]
    # One stretch where everything suddenly works. Unusual, but not a problem.
    lines[30:40] = [_log("INFO", 100, 200, i) for i in range(30, 40)]

    flagged = {a.line_no for a in detect(parse_logs("\n".join(lines)))}

    assert not (flagged & set(range(31, 41))), "flagged the window where things were fine"


# -- true positives -------------------------------------------------------


def test_an_outage_is_flagged_loudly():
    healthy = [_log("INFO", 100, 200, i) for i in range(60)]
    outage = [_log("ERROR", 9000, 503, i) for i in range(40)]

    flagged = detect(parse_logs("\n".join(healthy + outage)))

    assert len(flagged) >= 40
    signals = " ".join(s for a in flagged for s in a.signals)
    assert "ERROR level" in signals
    assert "HTTP 503" in signals


def test_an_error_burst_is_flagged_even_without_5xx_or_slow_requests():
    """The case no single line reveals: latency and status stay fine, but the
    error rate spikes in one window."""
    lines = [_log("INFO", 100, 200, i) for i in range(100)]
    lines[50:60] = [_log("ERROR", 100, 200, i) for i in range(50, 60)]

    flagged = {a.line_no for a in detect(parse_logs("\n".join(lines)))}

    assert flagged & set(range(51, 61))


# -- latency threshold ----------------------------------------------------


def test_threshold_is_infinite_on_too_few_samples():
    assert _latency_outlier_threshold(_records([100, 200])) == float("inf")


def test_constant_latency_does_not_flag_a_one_millisecond_excursion():
    """MAD is zero here, so a naive median + k*MAD would flag everything above
    the median by any margin at all."""
    threshold = _latency_outlier_threshold(_records([100] * 20))

    assert threshold > 101


def test_threshold_survives_a_partially_degraded_sample():
    """Regression: mean + 3*sigma is computed from the data it screens, so the
    slow requests raise the bar above themselves. At 25% degraded the old
    threshold reached 13886ms and stopped flagging 9000ms requests entirely.
    """
    baseline = [100] * 30
    degraded = [9000] * 10  # 25% of the sample

    threshold = _latency_outlier_threshold(_records(baseline + degraded))

    assert threshold < 9000, f"a 9000ms request must still be an outlier (got {threshold:.0f})"


def test_the_threshold_tracks_a_genuinely_slower_service():
    """A service that is simply slow, consistently, has no outliers. The
    threshold must scale with it rather than flagging every request."""
    threshold = _latency_outlier_threshold(_records([2000 + i % 50 for i in range(40)]))

    assert 2000 < threshold < 4000

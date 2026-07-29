"""Anomaly detection over parsed logs.

Two complementary signals:
  1. Per-line rules — ERROR/CRITICAL, 5xx status, and high-latency outliers
     (> mean + 3*std of observed latencies) are always surfaced.
  2. Windowed IsolationForest — logs are bucketed into fixed-size windows and
     scored on [error_rate, warn_rate, 5xx_rate, avg_latency, max_latency].
     Windows the model flags contribute their lines as anomalies. This catches
     error *bursts* that no single line reveals.
The model is unsupervised, so it works on any log stream with no training data.
"""

from __future__ import annotations

import statistics
from typing import List

import numpy as np
from sklearn.ensemble import IsolationForest

from .schema import Anomaly, LogRecord


# Scales the median absolute deviation so that, for normally distributed data,
# it estimates the same quantity as the standard deviation.
_MAD_TO_SIGMA = 1.4826


def _latency_outlier_threshold(records: List[LogRecord]) -> float:
    """Robust upper bound on "normal" latency.

    Uses median + k*MAD rather than mean + k*sigma. Mean and standard deviation
    are computed from the same data they are meant to screen, and both have a
    breakdown point of zero: the outliers inflate the threshold that is
    supposed to catch them, so the worse an incident gets the less of it is
    reported.

    Measured against a 30-request baseline at 100ms with a growing share
    degraded to 9000ms, asking whether a 9000ms request is flagged:

        degraded    mean+3*sigma      median+3*MAD
             6%     7119ms   yes       250ms   yes
            14%    10714ms   NO        250ms   yes
            25%    13886ms   NO        250ms   yes
            40%    16740ms   NO        250ms   yes
            50%    17900ms   NO      24343ms   NO

    The old threshold goes blind once roughly a tenth of traffic is affected --
    well inside the range where this is a real incident somebody is paged for.
    The MAD version holds until half the sample is degraded, which is its
    breakdown point and a hard limit of the technique, not a tuning choice.
    Past 50% the notion of "outlier" has stopped meaning anything useful: at
    that point the degraded path is the normal path, and the windowed detector
    below is what carries the signal.
    """
    lats = [r.latency_ms for r in records if r.latency_ms is not None]
    if len(lats) < 5:
        return float("inf")

    median = statistics.median(lats)
    mad = statistics.median([abs(x - median) for x in lats])

    if mad == 0:
        # Latency is near-constant, so MAD gives no scale to work with. Fall
        # back to a proportional band rather than to 0, which would flag every
        # request one millisecond above the median.
        return median * 2 + 50

    return median + 3 * _MAD_TO_SIGMA * mad


def _window_features(window: List[LogRecord]) -> List[float]:
    n = len(window) or 1
    errors = sum(1 for r in window if r.level in ("ERROR", "CRITICAL"))
    warns = sum(1 for r in window if r.level == "WARN")
    server_err = sum(1 for r in window if r.status and 500 <= r.status <= 599)
    lats = [r.latency_ms for r in window if r.latency_ms is not None]
    avg_lat = sum(lats) / len(lats) if lats else 0.0
    max_lat = max(lats) if lats else 0.0
    return [errors / n, warns / n, server_err / n, avg_lat, max_lat]


def detect(records: List[LogRecord], window: int = 10) -> List[Anomaly]:
    if not records:
        return []

    flagged: dict[int, Anomaly] = {}
    lat_thresh = _latency_outlier_threshold(records)

    # 1) per-line rules
    for r in records:
        signals = []
        if r.level in ("ERROR", "CRITICAL"):
            signals.append(f"{r.level} level")
        if r.status and 500 <= r.status <= 599:
            signals.append(f"HTTP {r.status}")
        if r.latency_ms is not None and r.latency_ms > lat_thresh:
            signals.append(f"latency {r.latency_ms}ms (outlier)")
        if signals:
            flagged[r.line_no] = Anomaly(line_no=r.line_no, raw=r.raw, score=1.0, signals=signals)

    # 2) windowed IsolationForest (needs a few windows to be meaningful)
    windows = [records[i:i + window] for i in range(0, len(records), window)]
    feats = [_window_features(w) for w in windows]
    if len(feats) >= 4 and any(any(f) for f in feats):
        X = np.array(feats, dtype=float)
        # contamination="auto" instead of a fixed 0.25. A hard-coded rate is an
        # assertion that a quarter of every log is anomalous, which the model
        # then dutifully satisfies -- on a healthy service with routine WARN
        # noise it manufactured three incidents out of nothing. An on-call tool
        # that cries wolf on a good day is worse than no tool.
        model = IsolationForest(contamination="auto", random_state=42)
        preds = model.fit_predict(X)
        raw_scores = -model.score_samples(X)  # higher = more anomalous

        # IsolationForest is symmetric: it isolates whatever is unusual, in
        # either direction. A window that is unusually *calm* is just as
        # isolated as one that is on fire, and reporting the quiet one as an
        # incident is nonsense. Require a flagged window to be worse than the
        # typical window on the signals that actually mean trouble.
        severities = [f[0] + f[2] for f in feats]  # error rate + 5xx rate
        median_severity = statistics.median(severities)

        for wi, (pred, score) in enumerate(zip(preds, raw_scores)):
            if pred != -1:
                continue
            if severities[wi] <= median_severity:
                continue
            for r in windows[wi]:
                sig = f"anomalous window #{wi + 1} (burst score {score:.2f})"
                if r.line_no in flagged:
                    if sig not in flagged[r.line_no].signals:
                        flagged[r.line_no].signals.append(sig)
                    flagged[r.line_no].score = max(flagged[r.line_no].score, float(score))
                elif r.level in ("ERROR", "CRITICAL", "WARN") or (r.status and r.status >= 500):
                    flagged[r.line_no] = Anomaly(line_no=r.line_no, raw=r.raw,
                                                 score=float(score), signals=[sig])

    return sorted(flagged.values(), key=lambda a: a.score, reverse=True)

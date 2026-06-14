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


def _latency_outlier_threshold(records: List[LogRecord]) -> float:
    lats = [r.latency_ms for r in records if r.latency_ms is not None]
    if len(lats) < 5:
        return float("inf")
    mean = statistics.mean(lats)
    std = statistics.pstdev(lats) or 1.0
    return mean + 3 * std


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
        model = IsolationForest(contamination=0.25, random_state=42)
        preds = model.fit_predict(X)
        raw_scores = -model.score_samples(X)  # higher = more anomalous
        for wi, (pred, score) in enumerate(zip(preds, raw_scores)):
            if pred != -1:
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

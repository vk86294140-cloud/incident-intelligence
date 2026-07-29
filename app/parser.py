"""Tolerant log parser: turns raw log text into structured LogRecords.

Handles common shapes without a rigid schema, e.g.:
  2026-06-13T10:00:01Z ERROR service=api latency_ms=1200 status=500 msg="db timeout"
  [2026-06-13 10:00:01] WARN  api  upstream slow (870ms)
  10:00:02 INFO checkout ok 200
Anything it can't pin down still becomes a record (level defaults to INFO).
"""

from __future__ import annotations

import re

from .schema import LogRecord

_LEVEL = re.compile(r"\b(CRITICAL|FATAL|ERROR|ERR|WARN(?:ING)?|INFO|DEBUG|TRACE)\b", re.I)
_TS = re.compile(r"\b(\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?Z?|\d{2}:\d{2}:\d{2})\b")
_LAT = re.compile(
    r"(?:latency_ms=|latency=|took=|duration=)?(\d{2,6})\s*ms\b|latency_ms=(\d{2,6})", re.I
)
_STATUS = re.compile(r"\bstatus[=:\s]+(\d{3})\b|\b(\d{3})\b(?=\s|$)", re.I)
_SERVICE = re.compile(r"\bservice[=:]\s*([\w.\-]+)|\b(?:svc|app)[=:]\s*([\w.\-]+)", re.I)

_LEVEL_NORM = {"ERR": "ERROR", "WARNING": "WARN", "FATAL": "CRITICAL", "TRACE": "DEBUG"}


def _norm_level(lvl: str) -> str:
    lvl = lvl.upper()
    return _LEVEL_NORM.get(lvl, lvl)


def parse_logs(text: str) -> list[LogRecord]:
    records: list[LogRecord] = []
    for i, line in enumerate(text.splitlines()):
        raw = line.rstrip()
        if not raw.strip():
            continue
        lvl_m = _LEVEL.search(raw)
        ts_m = _TS.search(raw)
        lat_m = _LAT.search(raw)
        st_m = _STATUS.search(raw)
        svc_m = _SERVICE.search(raw)

        latency = None
        if lat_m:
            latency = int(next(g for g in lat_m.groups() if g))
        status = None
        if st_m:
            cand = int(next(g for g in st_m.groups() if g))
            if 100 <= cand <= 599:
                status = cand
        service = None
        if svc_m:
            service = next((g for g in svc_m.groups() if g), None)

        records.append(
            LogRecord(
                line_no=i + 1,
                raw=raw,
                timestamp=ts_m.group(1) if ts_m else None,
                level=_norm_level(lvl_m.group(1)) if lvl_m else "INFO",
                service=service,
                latency_ms=latency,
                status=status,
                message=raw[:500],
            )
        )
    return records

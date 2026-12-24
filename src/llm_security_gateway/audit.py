"""SQLite audit log. Records metadata only, never prompt or reply content."""

import os
import sqlite3
from contextlib import closing
from datetime import UTC, datetime, timedelta

SCHEMA = """
CREATE TABLE IF NOT EXISTS audit_log (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    timestamp TEXT NOT NULL,
    client TEXT NOT NULL,
    model TEXT NOT NULL,
    action TEXT NOT NULL,
    injection_score REAL NOT NULL,
    pii_redacted INTEGER NOT NULL,
    status_code INTEGER NOT NULL,
    latency_ms REAL NOT NULL
)
"""


def _connect() -> sqlite3.Connection:
    conn = sqlite3.connect(os.getenv("AUDIT_DB_PATH", "audit.db"))
    conn.row_factory = sqlite3.Row
    conn.execute(SCHEMA)
    return conn


def log_event(
    client: str,
    model: str,
    action: str,
    injection_score: float,
    pii_redacted: int,
    status_code: int,
    latency_ms: float,
) -> None:
    with closing(_connect()) as conn, conn:
        conn.execute(
            "INSERT INTO audit_log (timestamp, client, model, action, injection_score,"
            " pii_redacted, status_code, latency_ms) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
            (
                datetime.now(UTC).isoformat(timespec="seconds"),
                client,
                model,
                action,
                injection_score,
                pii_redacted,
                status_code,
                round(latency_ms, 1),
            ),
        )


def recent_events(client: str, limit: int = 20) -> list[dict]:
    with closing(_connect()) as conn:
        rows = conn.execute(
            "SELECT * FROM audit_log WHERE client = ?"
            " ORDER BY timestamp DESC, id DESC LIMIT ?",
            (client, limit),
        ).fetchall()
    return [dict(row) for row in rows]


def _p95(values: list[float]) -> float:
    if not values:
        return 0.0
    ordered = sorted(values)
    index = max(0, round(0.95 * len(ordered)) - 1)
    return ordered[index]


def stats(client: str, hours: int = 24, now: datetime | None = None) -> dict:
    """Summarize a client's traffic for the last `hours` hours, bucketed by hour."""
    now = now or datetime.now(UTC)
    cutoff = (now - timedelta(hours=hours)).isoformat(timespec="seconds")
    with closing(_connect()) as conn:
        rows = conn.execute(
            "SELECT timestamp, action, pii_redacted, latency_ms FROM audit_log"
            " WHERE client = ? AND timestamp >= ?",
            (client, cutoff),
        ).fetchall()

    # One bucket per hour, oldest first, keyed like "2026-12-24T16"
    current_hour = now.replace(minute=0, second=0, microsecond=0)
    keys = [
        (current_hour - timedelta(hours=i)).isoformat()[:13]
        for i in range(hours - 1, -1, -1)
    ]
    buckets = {
        key: {"hour": key + ":00:00+00:00", "allowed": 0, "blocked": 0} for key in keys
    }

    totals = {"allowed": 0, "blocked": 0, "rate_limited": 0, "upstream_error": 0}
    latencies: list[float] = []
    pii_total = 0
    for row in rows:
        action = row["action"]
        totals[action] = totals.get(action, 0) + 1
        pii_total += row["pii_redacted"]
        if action == "allowed":
            latencies.append(row["latency_ms"])
        bucket = buckets.get(row["timestamp"][:13])
        if bucket is not None:
            kind = "allowed" if action == "allowed" else "blocked"
            bucket[kind] += 1

    return {
        "window_hours": hours,
        "total_requests": len(rows),
        **totals,
        "pii_redacted": pii_total,
        "p95_latency_ms": round(_p95(latencies), 1),
        "hourly": list(buckets.values()),
    }

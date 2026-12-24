"""SQLite audit log. Records metadata only, never prompt or reply content."""

import os
import sqlite3
from contextlib import closing
from datetime import UTC, datetime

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
            "SELECT * FROM audit_log WHERE client = ? ORDER BY id DESC LIMIT ?",
            (client, limit),
        ).fetchall()
    return [dict(row) for row in rows]

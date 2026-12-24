from contextlib import closing
from datetime import UTC, datetime, timedelta

from llm_security_gateway import audit

NOW = datetime(2026, 12, 24, 16, 30, tzinfo=UTC)


def add_event(action: str, minutes_ago: int, pii: int = 0, latency: float = 100.0):
    """Insert an event at a fixed time so the test does not depend on the clock."""
    with closing(audit._connect()) as conn, conn:
        conn.execute(
            "INSERT INTO audit_log (timestamp, client, model, action, injection_score,"
            " pii_redacted, status_code, latency_ms) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
            (
                (NOW - timedelta(minutes=minutes_ago)).isoformat(timespec="seconds"),
                "juan-app",
                "llama3.2:3b",
                action,
                0.0,
                pii,
                200,
                latency,
            ),
        )


def test_stats_counts_actions_and_pii():
    add_event("allowed", 5, pii=2)
    add_event("allowed", 10)
    add_event("blocked", 15)
    add_event("rate_limited", 20)

    stats = audit.stats("juan-app", hours=24, now=NOW)

    assert stats["total_requests"] == 4
    assert stats["allowed"] == 2
    assert stats["blocked"] == 1
    assert stats["rate_limited"] == 1
    assert stats["pii_redacted"] == 2


def test_stats_ignores_events_outside_the_window():
    add_event("allowed", 5)
    add_event("allowed", 60 * 25)  # 25 hours ago

    assert audit.stats("juan-app", hours=24, now=NOW)["total_requests"] == 1


def test_hourly_buckets_cover_the_window():
    add_event("allowed", 5)  # 16:25, current hour
    add_event("blocked", 90)  # 15:00, previous hour

    hourly = audit.stats("juan-app", hours=24, now=NOW)["hourly"]

    assert len(hourly) == 24
    assert hourly[-1] == {
        "hour": "2026-12-24T16:00:00+00:00",
        "allowed": 1,
        "blocked": 0,
    }
    assert hourly[-2]["blocked"] == 1


def test_p95_latency_uses_allowed_requests_only():
    for latency in range(1, 101):  # 1 to 100 ms
        add_event("allowed", 1, latency=float(latency))
    add_event("blocked", 1, latency=9999.0)

    assert audit.stats("juan-app", hours=24, now=NOW)["p95_latency_ms"] == 95.0

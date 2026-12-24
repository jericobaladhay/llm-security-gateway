import pytest

from llm_security_gateway import ratelimit


@pytest.fixture(autouse=True)
def test_env(monkeypatch, tmp_path):
    """Give every test its own API keys, a fresh audit database, and a fresh limiter."""
    monkeypatch.setenv("GATEWAY_API_KEYS", "juan-app:key-juan,pedro-app:key-pedro")
    monkeypatch.setenv("AUDIT_DB_PATH", str(tmp_path / "audit.db"))
    monkeypatch.setattr(ratelimit, "limiter", ratelimit.RateLimiter(limit=1000))

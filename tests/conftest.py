import pytest


@pytest.fixture(autouse=True)
def test_env(monkeypatch, tmp_path):
    """Give every test its own API keys and a fresh, empty audit database."""
    monkeypatch.setenv("GATEWAY_API_KEYS", "juan-app:key-juan,pedro-app:key-pedro")
    monkeypatch.setenv("AUDIT_DB_PATH", str(tmp_path / "audit.db"))

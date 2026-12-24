"""API key authentication for gateway clients."""

import hmac
import os

from fastapi import HTTPException, Security
from fastapi.security import APIKeyHeader

api_key_header = APIKeyHeader(name="X-API-Key", auto_error=False)


def load_api_keys() -> dict[str, str]:
    """Read keys from GATEWAY_API_KEYS, formatted as "client1:key1,client2:key2"."""
    raw = os.getenv("GATEWAY_API_KEYS", "")
    keys: dict[str, str] = {}
    for entry in raw.split(","):
        client, sep, key = entry.strip().partition(":")
        if sep and client and key:
            keys[key] = client
    return keys


def require_api_key(api_key: str | None = Security(api_key_header)) -> str:
    """Return the client name for a valid key, or reject the request with 401."""
    if api_key:
        for valid_key, client in load_api_keys().items():
            # compare_digest takes the same time whether the key is right or wrong,
            # so attackers cannot guess keys by measuring response times.
            if hmac.compare_digest(api_key.encode(), valid_key.encode()):
                return client
    raise HTTPException(
        status_code=401,
        detail="Invalid or missing API key",
        headers={"WWW-Authenticate": "ApiKey"},
    )

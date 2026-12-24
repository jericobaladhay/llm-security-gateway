import os

import httpx

OLLAMA_URL = os.getenv("OLLAMA_URL", "http://localhost:11434")


async def forward_chat(payload: dict) -> dict:
    """Send a chat request to the upstream LLM and return its JSON reply."""
    async with httpx.AsyncClient(timeout=120) as client:
        resp = await client.post(f"{OLLAMA_URL}/v1/chat/completions", json=payload)
        resp.raise_for_status()
        return resp.json()

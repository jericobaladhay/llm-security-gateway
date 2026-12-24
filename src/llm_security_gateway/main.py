import time
from typing import Literal

import httpx
from fastapi import Depends, FastAPI, HTTPException, Query, Response
from pydantic import BaseModel

from llm_security_gateway import audit
from llm_security_gateway.auth import require_api_key
from llm_security_gateway.proxy import forward_chat
from llm_security_gateway.ratelimit import enforce_rate_limit
from llm_security_gateway.security.injection import scan
from llm_security_gateway.security.pii import redact

app = FastAPI(title="LLM Security Gateway", version="0.1.0")


class Message(BaseModel):
    role: Literal["system", "user", "assistant"]
    content: str


class ChatRequest(BaseModel):
    model: str
    messages: list[Message]
    temperature: float | None = None


def _elapsed_ms(start: float) -> float:
    return (time.perf_counter() - start) * 1000


@app.get("/health")
async def health() -> dict:
    return {"status": "ok"}


@app.post("/v1/chat/completions")
async def chat_completions(
    req: ChatRequest,
    response: Response,
    client: str = Depends(enforce_rate_limit),
) -> dict:
    start = time.perf_counter()

    # 1. Block prompt injection. System messages come from the app, so only
    #    user and assistant messages (which a client can fake) are scanned.
    worst_score = 0.0
    for message in req.messages:
        if message.role == "system":
            continue
        result = scan(message.content)
        worst_score = max(worst_score, result.score)
        if result.blocked:
            audit.log_event(
                client, req.model, "blocked", result.score, 0, 403, _elapsed_ms(start)
            )
            raise HTTPException(
                status_code=403,
                detail={
                    "error": "prompt_injection_detected",
                    "score": result.score,
                    "matched_rules": result.matched_rules,
                },
            )
    response.headers["X-Gateway-Injection-Score"] = str(worst_score)

    # 2. Redact PII from every message before it leaves the gateway.
    pii_total = 0
    for message in req.messages:
        redaction = redact(message.content)
        message.content = redaction.text
        pii_total += redaction.total
    response.headers["X-Gateway-PII-Redacted"] = str(pii_total)

    # 3. Forward the cleaned request to the LLM.
    payload = req.model_dump(exclude_none=True)
    payload["stream"] = False  # streaming comes in a later version
    try:
        reply = await forward_chat(payload)
    except httpx.HTTPStatusError as e:
        status = e.response.status_code
        audit.log_event(
            client,
            req.model,
            "upstream_error",
            worst_score,
            pii_total,
            status,
            _elapsed_ms(start),
        )
        raise HTTPException(status_code=status, detail=e.response.text)
    except httpx.RequestError:
        audit.log_event(
            client,
            req.model,
            "upstream_error",
            worst_score,
            pii_total,
            502,
            _elapsed_ms(start),
        )
        raise HTTPException(status_code=502, detail="Upstream LLM is unreachable")

    audit.log_event(
        client, req.model, "allowed", worst_score, pii_total, 200, _elapsed_ms(start)
    )
    return reply


@app.get("/v1/audit/recent")
async def audit_recent(
    limit: int = Query(20, ge=1, le=100),
    client: str = Depends(require_api_key),
) -> list[dict]:
    """Return the calling client's most recent audit events."""
    return audit.recent_events(client, limit)

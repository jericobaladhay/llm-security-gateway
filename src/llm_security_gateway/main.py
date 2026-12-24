from typing import Literal

import httpx
from fastapi import FastAPI, HTTPException, Response
from pydantic import BaseModel

from llm_security_gateway.proxy import forward_chat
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


@app.get("/health")
async def health() -> dict:
    return {"status": "ok"}


@app.post("/v1/chat/completions")
async def chat_completions(req: ChatRequest, response: Response) -> dict:
    # 1. Block prompt injection. System messages come from the app, so only
    #    user and assistant messages (which a client can fake) are scanned.
    worst_score = 0.0
    for message in req.messages:
        if message.role == "system":
            continue
        result = scan(message.content)
        worst_score = max(worst_score, result.score)
        if result.blocked:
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
        return await forward_chat(payload)
    except httpx.HTTPStatusError as e:
        raise HTTPException(status_code=e.response.status_code, detail=e.response.text)
    except httpx.RequestError:
        raise HTTPException(status_code=502, detail="Upstream LLM is unreachable")

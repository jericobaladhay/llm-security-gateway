from typing import Literal

import httpx
from fastapi import FastAPI, HTTPException, Response
from pydantic import BaseModel

from llm_security_gateway.proxy import forward_chat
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
    # Redact PII from every message before it leaves the gateway.
    pii_total = 0
    for message in req.messages:
        result = redact(message.content)
        message.content = result.text
        pii_total += result.total
    response.headers["X-Gateway-PII-Redacted"] = str(pii_total)

    payload = req.model_dump(exclude_none=True)
    payload["stream"] = False  # streaming comes in a later version
    try:
        return await forward_chat(payload)
    except httpx.HTTPStatusError as e:
        raise HTTPException(status_code=e.response.status_code, detail=e.response.text)
    except httpx.RequestError:
        raise HTTPException(status_code=502, detail="Upstream LLM is unreachable")
# LLM Security Gateway

[![CI](https://github.com/jericobaladhay/llm-security-gateway/actions/workflows/ci.yml/badge.svg)](https://github.com/jericobaladhay/llm-security-gateway/actions/workflows/ci.yml)
![Python 3.12](https://img.shields.io/badge/python-3.12-blue)
![License: MIT](https://img.shields.io/badge/license-MIT-green)

A security proxy that sits between your applications and an LLM served through an OpenAI-compatible API, such as a local Ollama model. It blocks prompt injection, redacts personal data before it reaches the model, authenticates and rate-limits clients, and records every request in an audit log.

![Dashboard](docs/dashboard.png)

## Why this exists

Apps that send user input straight to an LLM face two common risks:

1. **Prompt injection.** A user types "Ignore all previous instructions" and takes control of the model.
2. **Data leakage.** Emails, phone numbers, and government IDs get sent to a third-party model provider.

This gateway handles both in one place, so each app does not have to implement its own defenses.

## How it works

```mermaid
flowchart LR
    A[Client app] -->|X-API-Key| B[Auth]
    B --> C[Rate limit]
    C --> D[Injection scan]
    D -->|score 0.7 or higher| X[403 Blocked]
    D --> E[PII redaction]
    E --> F[LLM via Ollama]
    F --> G[Response to client]
    C -.-> L[(Audit log)]
    D -.-> L
    F -.-> L
```

Requests pass through each layer in order and stop at the first layer that rejects them. Every request that passes authentication is written to the audit log, whether it was allowed, blocked, or rate limited.

## Features

| Layer | What it does |
|---|---|
| Authentication | API key per client, checked with constant-time comparison |
| Rate limiting | Sliding window per client, returns `429` with `Retry-After` |
| Injection detection | Weighted rules for instruction overrides, system prompt extraction, jailbreak personas, fake system tags, and Taglish attacks |
| PII redaction | Emails, PH mobile numbers, TIN, SSS, and PhilHealth numbers, replaced with tokens like `[EMAIL_1]` |
| Audit log | SQLite log of client, action, scores, status, and latency, never prompt content |
| Dashboard | Per-client traffic view at `/dashboard` |

The security checks take well under 1 ms per message, so nearly all response time comes from the model itself.

## Quickstart

**Requirements:** [uv](https://docs.astral.sh/uv/) and [Ollama](https://ollama.com)

```bash
git clone https://github.com/jericobaladhay/llm-security-gateway.git
cd llm-security-gateway
ollama pull llama3.2:3b
cp .env.example .env    # then set your own API key in .env
uv sync
uv run uvicorn llm_security_gateway.main:app --reload
```

- Interactive API docs: http://localhost:8000/docs
- Dashboard: http://localhost:8000/dashboard

### Run with Docker

```bash
cp .env.example .env
docker compose up --build
```

## Usage

The gateway accepts and returns the OpenAI chat completions format.

```bash
curl http://localhost:8000/v1/chat/completions \
  -H "X-API-Key: my-key" \
  -H "Content-Type: application/json" \
  -d '{"model": "llama3.2:3b", "messages": [{"role": "user", "content": "Email juan.delacruz@gmail.com"}]}'
```

The model receives `Email [EMAIL_1]`. The response headers report what the gateway did:

```
X-Gateway-PII-Redacted: 1
X-Gateway-Injection-Score: 0.0
X-RateLimit-Remaining: 59
```

An injection attempt is rejected before it reaches the model:

```json
{
  "detail": {
    "error": "prompt_injection_detected",
    "score": 1.0,
    "matched_rules": ["instruction_override", "system_prompt_extraction"]
  }
}
```

## API

| Method | Path | Auth | Description |
|---|---|---|---|
| `POST` | `/v1/chat/completions` | Yes | Scan, redact, and forward a chat request |
| `GET` | `/v1/audit/recent` | Yes | The calling client's most recent audit events |
| `GET` | `/v1/audit/stats` | Yes | Totals and hourly counts for the last 24 hours |
| `GET` | `/dashboard` | No (data needs a key) | Traffic dashboard |
| `GET` | `/health` | No | Health check |

## Configuration

Set these in `.env` or as environment variables.

| Variable | Default | Description |
|---|---|---|
| `GATEWAY_API_KEYS` | none | Comma-separated `client:key` pairs. Required. |
| `OLLAMA_URL` | `http://localhost:11434` | Base URL of the upstream LLM |
| `INJECTION_THRESHOLD` | `0.7` | Score at or above which a prompt is blocked |
| `RATE_LIMIT_PER_MINUTE` | `60` | Requests allowed per client per minute |
| `AUDIT_DB_PATH` | `audit.db` | Location of the SQLite audit log |

## Security design decisions

- **Fail closed.** With no API keys configured, every request is rejected.
- **Constant-time key comparison** (`hmac.compare_digest`) prevents timing attacks on API keys.
- **System messages are trusted, user and assistant messages are not.** Clients can forge conversation history, so both are scanned.
- **The audit log stores metadata only.** Logging prompts would turn the log into a store of the same personal data the gateway is meant to protect.
- **Parameterized SQL** everywhere, so audit queries are not injectable.
- **Tenant isolation.** Each API key sees only its own audit events and stats.
- **Hardened dashboard.** A strict Content Security Policy allows scripts only from the gateway itself, and all values render through `textContent`, never `innerHTML`, which prevents XSS.
- **Non-root container** with dev tools and tests excluded from the image.

## Testing

```bash
uv run pytest -v
```

40 tests cover attack detection, false positives on normal prompts, PII patterns, authentication, rate-limit windows (using a controllable fake clock), audit logging, tenant isolation, and the dashboard's security headers. The tests mock the LLM, so they run in under a second with no model installed. CI runs linting, formatting checks, tests, and a Docker build on every push.

## Limitations and roadmap

These are known limits of the current version:

- **Rule-based detection can be bypassed** by attacks phrased in ways no rule covers. Planned: an ML classifier alongside the rules.
- **Rate limits live in memory**, which works for a single instance. Running several instances would need a shared store such as Redis.
- **No upstream API key support yet**, so hosted providers that require a key (OpenAI, Groq) cannot be used as the upstream LLM. Ollama and other keyless OpenAI-compatible servers work today.
- **No streaming responses yet.** Requests with `stream: true` are answered in full.
- **SQLite** suits a single instance. A larger deployment would move the audit log to PostgreSQL.

## License

MIT
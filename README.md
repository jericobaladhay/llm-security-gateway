# LLM Security Gateway

[![CI](https://github.com/jericobaladhay/llm-security-gateway/actions/workflows/ci.yml/badge.svg)](https://github.com/jericobaladhay/llm-security-gateway/actions/workflows/ci.yml)

A security proxy that sits between your apps and any OpenAI-compatible LLM. It blocks prompt injection, redacts PII, authenticates clients, and keeps an audit log.

## Features

- Prompt injection and jailbreak detection, including Taglish attacks
- PII redaction for emails, PH mobile numbers, TIN, SSS, and PhilHealth numbers
- API key authentication with constant-time comparison
- SQLite audit log that records metadata only, never prompt content

## Quickstart

```bash
cp .env.example .env
uv sync
uv run uvicorn llm_security_gateway.main:app --reload
```

Open http://localhost:8000/docs to try the API.

## Run with Docker

```bash
cp .env.example .env
docker compose up --build
```

## Run tests

```bash
uv run pytest -v
```
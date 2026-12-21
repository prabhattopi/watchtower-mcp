# Watchtower MCP

24/7 Self-Healing API & Dependency Drift Agent built for **FRONTIER//26 (SHIP Track)**.

## What it does
Monitors upstream APIs, SDKs, and package releases, traces breaking changes across a target GitHub repository, synthesizes minimal fixes with Gemini, and opens a GitHub Pull Request only after cryptographic HMAC-SHA256 human approval.

## Architecture
- `agent/` — Python 3.11+ (`uv`), FastAPI, PydanticAI, `mcp` v2.4.0 (`MCPServer`, `2026-07-28` spec), Google GenAI SDK.
- `web/` — Next.js 16.5.3, React 19.3, Tailwind CSS v4.3, Vercel AI SDK 7.1.
- `docs/` — Architecture diagrams and demo documentation.

## Status
Under active phased development.
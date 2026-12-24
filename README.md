# Watchtower MCP

**Self-Healing API & Dependency Drift Agent with Cryptographic Human Approval Gates**

![Watchtower MCP — Self-Healing Dependency Drift Agent](./docs/watcher-thumbnail.png)

Built for **FRONTIER//26 (SHIP Track)** to turn silent upstream SDK deprecations and breaking version bumps into verified, minimal, human-approved Pull Requests.

---

## Why Watchtower MCP?

Most AI coding agents either leave dependency rot unattended or blindly push unreviewed PRs. Watchtower MCP pairs continuous PyPI/npm drift detection and exact import-line tracing with production security guardrails:

- **Live Registry Drift Detection (`detector.py`):** Queries PyPI JSON and npm registry metadata concurrently with curated SDK deprecation rules (e.g., `google-generativeai` → `google-genai`, `@google/generative-ai` → `@google/genai`) and PEP 503 name normalization.
- **Exact Repo Impact Tracing (`tracer.py`):** Parses `requirements*.txt`, `pyproject.toml` (PEP 621 & PEP 735), and `package.json`, conserves GitHub REST quota via `raw.githubusercontent.com` for public repos, blocks disguised binaries (`\x00` bytes) and oversized payloads, and maps exact manifest + import line numbers.
- **Guarded AI Patch Cascade (`healer.py`):** Synthesizes minimal diffs via `gemini-4-hydrogen` → `gemini-3.5-flash-lite` → deterministic rule-based fallback. Only pre-selected scanned paths may be modified (`.env*`, `.git/`, `.github/workflows/`, and traversal paths are blocked).
- **Indirect Prompt-Injection Guard (`security.py`):** Wraps untrusted repository code in data-only XML fences and flags embedded directives (`ignore previous instructions`, secret exfiltration, forced workflow edits).
- **TOCTOU-Safe HMAC-SHA256 Approval Gate (`security.py`, `github_pr.py`):** Computes a canonical SHA-256 digest of the proposed edits and mints an expiring HMAC-SHA256 token verified in constant time (`hmac.compare_digest`). Tampered or expired tokens are blocked with **HTTP `403`** before any GitHub API call runs.
- **Atomic Git Data API Pull Requests (`github_pr.py`):** Writes one atomic Git tree, commit, feature branch, and PR (or dry-run preview without requiring write credentials).
- **MCP Streamable HTTP Server (`mcp_server.py`):** Mounts 5 typed tools at `/mcp` via `mcp` v2 `MCPServer`, including HMAC-gated `open_approved_pr`.
- **Immutable Audit Store (`store.py`):** Atomic JSON persistence by default; automatically switches to PostgreSQL (Neon) when `DATABASE_URL` is configured.

---

## Architecture

```mermaid
flowchart LR
    U[Developer / Judge] --> W[Next.js 16.5.3 Control Room<br/>web/]
    IDE[MCP Client / Agent] -->|/mcp Streamable HTTP| MCP[MCPServer<br/>5 Typed Tools]

    W -->|REST JSON| API[FastAPI Control Plane<br/>agent/src/watchtower/api.py]
    MCP --> RT[Shared Runtime]
    API --> RT

    RT --> DET[Drift Detector<br/>PyPI + npm]
    RT --> TR[Impact Tracer<br/>Manifests + Imports]
    RT --> HL[Patch Healer<br/>Gemini Cascade + Fallback]
    RT --> SEC[Security Gate<br/>Injection Guard + SHA-256 + HMAC]
    RT --> ST[(Audit Store<br/>Atomic JSON / Neon Postgres)]

    DET --> PYPI[(PyPI / npm Registries)]
    TR --> GH[(GitHub Repos)]
    HL --> GEM[(Google Gemini API)]
    SEC -->|Verified Token Only| PR[Atomic Git Data API PR]
    PR --> GH
```

---

## Repository Structure

```text
watchtower-mcp/
├── .github/workflows/ci.yml    # Automated ruff, pytest, tsc, and Next.js build checks
├── agent/
│   ├── Dockerfile              # Non-root production container with uv
│   ├── .dockerignore
│   ├── pyproject.toml          # uv + hatchling + pytest + ruff config
│   ├── uv.lock
│   ├── src/watchtower/
│   │   ├── api.py              # FastAPI routes + CORS + /mcp mount
│   │   ├── config.py           # SecretStr pydantic-settings config
│   │   ├── detector.py         # Async PyPI/npm drift & deprecation scanner
│   │   ├── github_pr.py        # HMAC-gated atomic GitHub PR creator
│   │   ├── healer.py           # Gemini patch cascade, diff builder, path guard
│   │   ├── mcp_server.py       # 5 MCP tools & MCPServer wiring
│   │   ├── models.py           # Shared Pydantic domain schemas
│   │   ├── security.py         # SHA-256 digest, HMAC tokens, injection heuristics
│   │   ├── store.py            # Atomic JSON + optional Postgres audit/proposal store
│   │   └── tracer.py           # Manifest parsers, safe GitHub fetcher, import tracer
│   └── tests/                  # 26 deterministic offline unit tests
├── web/
│   └── src/
│       ├── app/                # Next.js 16.5.3 App Router shell & Tailwind v4 theme
│       ├── components/         # ControlRoom, StatusBar, AuditPanel, PatchWorkbench, DiffViewer, AuditLogAndMcp
│       └── lib/                # Typed API client & TypeScript schema mirror
├── docs/                       # Submission assets & demo notes
│   └── watcher-thumbnail.png   # Project banner thumbnail
├── LICENSE                     # MIT License
└── README.md
```

---

## Quick Start (Local)

### Prerequisites

- Python 3.11+ and [`uv`](https://docs.astral.sh/uv/)
- Node.js 22+ (tested on Node 26) and `npm`

### 1. Start the FastAPI + MCP Backend

```bash
cd agent
cp .env.example .env   # Optional: add GEMINI_API_KEY, GITHUB_TOKEN, APPROVAL_SECRET
uv sync
uv run uvicorn watchtower.api:app --port 8000
```

- **API Docs (Swagger):** http://127.0.0.1:8000/docs
- **Health Check:** http://127.0.0.1:8000/health
- **MCP Endpoint:** http://127.0.0.1:8000/mcp

### 2. Start the Next.js Control Room

```bash
cd web
echo "NEXT_PUBLIC_API_BASE_URL=http://127.0.0.1:8000" > .env.local
npm install
npm run dev
```

Open http://localhost:3000 (use `localhost` to match default CORS `FRONTEND_ORIGIN=http://localhost:3000`).

---

## Environment Variables

### Backend (`agent/.env`)

| Variable | Required | Purpose |
| :--- | :--- | :--- |
| `APPROVAL_SECRET` | Yes in prod (`>=16` chars) | Signs & verifies HMAC-SHA256 approval tokens. Generate: `python -c "import secrets; print(secrets.token_hex(32))"` |
| `FRONTEND_ORIGIN` | Yes in prod | Comma-separated allowed CORS origins (e.g., Vercel URL + `http://localhost:3000`) |
| `WATCHTOWER_ENV` | Recommended | `development`, `test`, or `production` (fails closed with HTTP `503` if `APPROVAL_SECRET` missing in prod) |
| `GEMINI_API_KEY` | Optional | Google AI Studio key enabling live Gemini patch synthesis (falls back to deterministic healer if unset) |
| `GEMINI_PRIMARY_MODEL` | Optional | Default `gemini-4-hydrogen` |
| `GEMINI_TRIAGE_MODEL` | Optional | Default `gemini-3.5-flash-lite` |
| `GITHUB_TOKEN` | Optional | Fine-grained PAT (Contents + Pull requests read/write on target repo) for live PR creation |
| `DATABASE_URL` | Optional | PostgreSQL connection URL (e.g., Neon) for durable cloud persistence |

### Frontend (`web/.env.local` / Vercel)

| Variable | Required | Purpose |
| :--- | :--- | :--- |
| `NEXT_PUBLIC_API_BASE_URL` | Yes | Base URL of the FastAPI backend (no trailing slash) |

---

## Verification & Quality Checks

```bash
# Backend tests & linter (26 deterministic offline tests)
cd agent
uv run pytest -v
uv run ruff check .

# Frontend typecheck & production build
cd ../web
npm run typecheck
npm run build
```

---

## MCP Tools Exposed (`/mcp`)

| Tool | Purpose | HMAC Gate |
| :--- | :--- | :--- |
| `scan_dependencies_tool` | Check PyPI/npm package lists for drift & deprecations | No |
| `audit_github_repo` | Parse manifests & trace exact import lines on a GitHub repo | No |
| `propose_dependency_patch` | Generate a guarded diff with injection flags & SHA-256 digest | No |
| `open_approved_pr` | Open a GitHub PR (or dry-run) after verifying approval token | **Yes** |
| `list_audit_events` | Inspect recent scans, proposals, approvals, and blocked attempts | No |

---

## Acknowledgments & External Resources

- Public package metadata from the [PyPI JSON API](https://docs.pypi.org/api/json/) and the [npm Registry](https://www.npmjs.com/).
- Repository inspection and atomic Pull Requests via the [GitHub REST](https://docs.github.com/en/rest) & [Git Data APIs](https://docs.github.com/en/rest/git).
- Optional patch generation via the [Google Gemini API](https://ai.google.dev/gemini-api/docs) ([`google-genai` SDK](https://github.com/googleapis/python-genai)).
- [Model Context Protocol](https://modelcontextprotocol.io/) server powered by the [Python `mcp` SDK](https://github.com/modelcontextprotocol/python-sdk) (`MCPServer`).
- Dashboard icons from [`lucide-react`](https://lucide.dev/) and fonts ([Inter](https://fonts.google.com/specimen/Inter), [JetBrains Mono](https://fonts.google.com/specimen/JetBrains+Mono)) via [`next/font/google`](https://nextjs.org/docs/app/api-reference/components/font).

---

## License

Released under the [MIT License](./LICENSE).

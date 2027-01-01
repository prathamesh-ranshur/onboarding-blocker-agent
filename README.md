# Onboarding Blocker Agent

Multi-agent B2B onboarding diagnostics assistant built with **LangGraph**, **FastAPI**, **Gemini**, **ChromaDB**, optional **Redis Cloud**, **Google Drive sync**, and **MCP Python SDK v2**.

It ingests raw customer setup logs across SSO, webhooks, API auth, CORS/networking, rate limits, and TLS/DNS—deterministically scrubbing secrets before any LLM call, retrieving grounded runbook chunks, and verifying every cited quote against local Markdown docs.

**Live Demo:** [onboarding-blocker-agent.onrender.com]([https://www.google.com/search?q=https%3A%2F%2Fonboarding-blocker-agent.onrender.com](https://onboarding-blocker-agent.onrender.com/) · **API Docs:** [Swagger UI](https://www.google.com/search?q=https%3A%2F%2Fonboarding-blocker-agent.onrender.com%2Fdocs)









## Architecture

```mermaid
flowchart LR
    D0["Google Drive Runbooks"] -->|"sync_drive_docs.py"| KB["docs/*.md"]
    A["Raw Customer Log"] --> B["1. Redact (Regex, Zero-LLM)"]
    B --> C["2. Cache (Redis / In-Memory TTL)"]
    C -->|"Hit"| G["Return Verified Diagnosis"]
    C -->|"Miss"| D["3. Triage + Prompt-Injection Guardrail"]
    D -->|"Blocked"| X["400 / Halted Safely"]
    D --> E["4. RAG (ChromaDB Local / Redis Vector Store)"]
    KB --> E
    E --> F["5. Specialist (Gemini)"]
    F --> H["6. Deterministic Citation Verifier"]
    H --> G
```

## Key Features

- **Zero-trust secret redaction:** Idempotent regex scrubber removes API keys, bearer tokens, webhook secrets, and emails before any LLM call.
- **Persistent local RAG + optional Redis caching:** Uses **ChromaDB** (`VECTOR_BACKEND=auto` → `chroma`) for disk-backed vector search at `$0`, plus optional **Redis Cloud / Upstash** (`REDIS_URL`) for distributed exact/semantic response caching (automatically falls back to in-memory TTL cache when `SKIP_REDIS=true`).
- **Google Drive runbook sync:** `scripts/sync_drive_docs.py` pulls `.md` runbooks from a shared Google Drive folder into `docs/` (with path-traversal checks) and triggers `POST /docs/reindex`.
- **6-stage live HUD:** Single-page Iron Man red-and-gold interface (`static/index.html`, `styles.css`, `app.js`) with an animated Arc Reactor scanner, per-step latency badges, `skipped`/`blocked` states, SSE streaming, single-row metadata badges (`citations: X/Y verified`), drag-and-drop log loading, recent scan history, and copyable ticket replies.
- **Manage Docs drawer:** List, upload (`.md`), delete (path-traversal protected), and reindex troubleshooting runbooks live without restarting the server.
- **Security & guardrails:** Prompt-injection detection at triage, outbound secret/command sanitization, user/admin roles with constant-time key checks, per-IP sliding-window rate limiting, and strict CSP (`script-src 'self'`, `style-src 'self'`, `frame-ancestors 'none'`, `object-src 'none'`).
- **Typed MCP SDK v2 server:** Exposes `diagnose_onboarding_blocker` via `from mcp.server.mcpserver import MCPServer` for IDE/agent clients such as Cline.

## Quickstart

### Prerequisites
- Python **3.11+** and [uv](https://www.google.com/search?q=https%3A%2F%2Fdocs.astral.sh%2Fuv%2F)
- A Google AI Studio API key (`GOOGLE_API_KEY`)
- *(Optional)* Redis Cloud / Upstash (`REDIS_URL`) — not required locally
- *(Optional)* Google Cloud Service Account JSON for Google Drive sync

### 1. Clone & configure environment

**Windows PowerShell 5.1:**
```powershell
git clone https://github.com/prathamesh-ranshur/onboarding-blocker-agent.git
cd onboarding-blocker-agent
Copy-Item .env.example .env
```

**macOS / Linux:**
```bash
git clone https://github.com/prathamesh-ranshur/onboarding-blocker-agent.git
cd onboarding-blocker-agent
cp .env.example .env
```

Edit `.env` with your local values (never commit `.env`):
```env
GOOGLE_API_KEY=<YOUR_GOOGLE_API_KEY>
GEMINI_FAST_MODEL=gemini-3.5-flash-lite
GEMINI_PRO_MODEL=gemini-3.5-flash-lite
ENABLE_CAG_CONTEXT_CACHE=false

# Vector store: auto (Redis when connected, else local persistent ChromaDB) | chroma | redis
VECTOR_BACKEND=auto

# Offline zero-cost defaults (no Docker or Redis required)
SKIP_REDIS=true
USE_REDIS_FALLBACK=true

# Optional: enable live Redis Cloud / Upstash exact + semantic caching
# SKIP_REDIS=false
# REDIS_URL=redis://default:<YOUR_PASSWORD>@<HOST>:<PORT>

# Optional: Google Drive runbook sync
# GOOGLE_DRIVE_FOLDER_ID=<YOUR_FOLDER_ID>
# GOOGLE_DRIVE_CREDENTIALS=gdrive-service-account.json
# APP_BASE_URL=http://127.0.0.1:8090

# Access control (see "Access control" below). Generate each key with:
#   python -c "import secrets; print(secrets.token_urlsafe(32))"
# APP_API_KEY=<USER_KEY>      # when set, diagnosing requires signing in
# ADMIN_API_KEY=<ADMIN_KEY>   # required to upload, delete or reindex runbooks
# RATE_LIMIT_RPM=30
```

### 2. Install & run locally

```powershell
uv sync
uv run uvicorn app.main:app --port 8090
```

Open **`http://127.0.0.1:8090/`** for the HUD or **`http://127.0.0.1:8090/docs`** for Swagger UI.

Verify backend health in PowerShell:
```powershell
Invoke-RestMethod http://127.0.0.1:8090/health | Select-Object status, redis_connected, rag_backend, indexed_chunks
```

## Access control

| Role | Key | Can do |
| :--- | :--- | :--- |
| User | `APP_API_KEY` | Diagnose, list runbooks, view cache stats. If unset, these are public. |
| Admin | `ADMIN_API_KEY` | Everything above, plus upload, delete and reindex runbooks. If unset, runbook changes are disabled. |

API clients send the key in the `X-API-Key` header. In the web UI, use **Sign In**: the key is exchanged for an 8-hour `HttpOnly` cookie. Changing a key signs out everyone who used it. Keys are shared per role; there are no individual user accounts.

## Google Drive Runbook Sync

1. Enable the **Google Drive API** in Google Cloud Console and create a Service Account.
2. Download its JSON key as `gdrive-service-account.json` in the project root (gitignored).
3. Share your Drive runbooks folder (**Viewer** access) with the service account's `client_email`.
4. Set `GOOGLE_DRIVE_FOLDER_ID` and `ADMIN_API_KEY` in `.env` and run with `uvicorn` active:

```powershell
uv run python scripts\sync_drive_docs.py
```

## API Endpoints

| Method | Path | Purpose |
| :--- | :--- | :--- |
| `GET` | `/` | Single-page diagnostic HUD |
| `GET` | `/health` | Health status, `redis_connected`, `rag_backend`, `indexed_chunks` |
| `POST` | `/diagnose` | Full 6-stage synchronous diagnosis |
| `POST` | `/diagnose/stream` | Real-time SSE streaming diagnosis |
| `POST` | `/auth/login`, `/auth/logout` | Start or end a web UI session |
| `GET` | `/auth/session` | Current role and whether sign-in is required |
| `GET` | `/docs/list` | List indexed Markdown runbooks and section counts |
| `POST` | `/docs/upload` | Upload and index a new `.md` runbook |
| `DELETE` | `/docs/{filename}` | Safely delete a `.md` runbook (path-traversal protected) |
| `POST` | `/docs/reindex` | Rebuild RAG index from `docs/*.md` |
| `GET` | `/cache/stats` | Cache hit rate and entry count |

## Testing & Linting

Offline test mode requires no Docker, Redis, or live API keys:

**Windows PowerShell 5.1:**
```powershell
$env:SKIP_REDIS="true"
uv run pytest -v
uv run ruff check app tests
```

**macOS / Linux:**
```bash
SKIP_REDIS=true uv run pytest -v
uv run ruff check app tests
```

## Deployment

### Google Cloud Run
```bash
gcloud run deploy onboarding-blocker-agent \
  --source . \
  --region asia-south1 \
  --allow-unauthenticated \
  --set-env-vars "VECTOR_BACKEND=chroma,SKIP_REDIS=true,USE_REDIS_FALLBACK=true,GEMINI_FAST_MODEL=gemini-3.5-flash-lite,GEMINI_PRO_MODEL=gemini-3.5-flash-lite" \
  --set-secrets "GOOGLE_API_KEY=GOOGLE_API_KEY:latest"
```
*(Add `REDIS_URL` as a secret and set `SKIP_REDIS=false` to enable persistent caching across Cloud Run instances.)*

### Render
1. Connect this GitHub repository as a **Web Service** (Docker runtime).
2. Set environment variables: `GOOGLE_API_KEY`, `GEMINI_FAST_MODEL`, `GEMINI_PRO_MODEL`, `VECTOR_BACKEND=chroma`, `SKIP_REDIS=true`, `USE_REDIS_FALLBACK=true` (and optional `APP_API_KEY`, `ADMIN_API_KEY`, `REDIS_URL`).
3. Set the Health Check Path to **`/health`** and deploy.

## Project Structure

```text
onboarding-blocker-agent/
├── app/
│   ├── main.py          # FastAPI app, REST/SSE routes, static mounting
│   ├── agents.py        # Triage guardrail, specialist, citation verifier
│   ├── graph.py         # LangGraph StateGraph orchestration
│   ├── cache_rag.py     # ChromaDB / Redis Vector Store + TTL cache
│   ├── redactor.py      # Deterministic zero-LLM regex PII/secret scrubber
│   ├── auth.py          # User/admin roles and signed session cookies
│   ├── grounding.py     # Relevance gate and citation support checks
│   ├── security.py      # Guardrails, rate limiter, strict CSP middleware
│   ├── mcp_server.py    # Typed MCP Python SDK v2 server
│   ├── schemas.py       # Pydantic request/response models
│   └── config.py        # Environment settings
├── docs/                # Indexed troubleshooting runbooks (6 .md files)
│   ├── sso_setup.md
│   ├── webhooks.md
│   ├── api_auth.md
│   ├── cors_and_networking.md
│   ├── rate_limits_and_quotas.md
│   └── tls_certificates_and_dns.md
├── scripts/
│   └── sync_drive_docs.py
├── static/
│   ├── index.html       # HUD markup (zero inline scripts/styles)
│   ├── styles.css       # Red-and-gold HUD + Arc Reactor animation
│   └── app.js           # Stepper, SSE stream, Manage Docs drawer, history
└── tests/
    ├── test_api.py
    ├── test_auth.py
    ├── test_evals.py
    ├── test_grounding.py
    ├── test_isolation.py
    ├── test_mcp.py
    ├── test_redactor.py
    └── test_security.py
```

## Security Notes

- Keep `.env`, `gdrive-service-account.json`, `.checkpoints/`, and local ChromaDB persistence directories in `.gitignore`.
- Logs are redacted before they enter the graph, so checkpoints only hold redacted text. **Checkpoints written by earlier versions contain raw logs:** delete `.checkpoints/` when upgrading and rotate any credentials that were pasted in.
- Redaction is pattern-based and cannot catch every secret format. IP addresses are kept because network diagnosis needs them.
- Cached answers are reused only for the same customer, environment, hint and error codes.
- "Verified" means each quote appears in a runbook section the model was shown, and the advice shares vocabulary with that section. It is a lexical check, not proof that the advice is correct. Logs that match no runbook are escalated to a human.
- `DELETE /docs/{filename}` and `sync_drive_docs.py` enforce strict `.md` extensions and resolved parent-directory checks to block path traversal.
- CSP drops `'unsafe-inline'` by serving all CSS and JS from `/static/styles.css` and `/static/app.js`.

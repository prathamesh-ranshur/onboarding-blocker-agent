# Multi-Agent B2B Onboarding Blocker Agent (RAG + CAG + Redis)

Production-grade B2B onboarding diagnostics engine built with **LangGraph**, **Google Gemini (`langchain-google-genai>=4.6.1`)**, **Redis Stack (`langchain-redis`)**, **FastAPI**, and **MCP Python SDK v2 (`MCPServer`)**.

## Architecture

```mermaid
flowchart TD
    A["Raw Customer Setup Log (FastAPI / MCP v2)"] --> B["Deterministic Regex Redactor (Zero LLM)"]
    B --> C{"Redis / TTL Exact & Semantic Cache"}
    C -- "Cache Hit" --> H["Verified DiagnoseResponse"]
    C -- "Cache Miss" --> D["Fast Triage Agent (GEMINI_FAST_MODEL)"]
    D --> E["Hybrid RAG Retriever (RedisVectorStore / BM25+Cosine)"]
    E --> F{"Conditional Router"}
    F --> F1["SSO Specialist (GEMINI_PRO + CAG)"]
    F --> F2["Webhooks Specialist (GEMINI_PRO + CAG)"]
    F --> F3["API Auth Specialist (GEMINI_PRO + CAG)"]
    F --> F4["CORS & Network Specialist (GEMINI_PRO + CAG)"]
    F1 & F2 & F3 & F4 --> G["Deterministic Python Citation Verifier"]
    G -- "Verified" --> I["Store in Exact + Semantic Cache"] --> H
    G -- "Failed (Retry 1)" --> E
    G -- "Failed (Max Retries)" --> J["Escalate to Human FDE"] --> H
```

## Quickstart (Windows PowerShell / macOS / Linux)

```bash
# 1. Navigate to the project folder
cd D:\fde-lab\projects\onboarding-blocker-agent

# 2. Install dependencies with uv (Python 3.11+)
uv sync

# 3. Copy environment template (leave GOOGLE_API_KEY blank for offline deterministic demo)
cp .env.example .env

# 4. (Optional) Start Redis Stack (port 6379) + RedisInsight (port 8001)
docker compose up -d

# 5. Run the test suite (works with or without Docker / API keys)
uv run pytest -v
```

## Running the FastAPI Server

```bash
uv run uvicorn app.main:app --host 0.0.0.0 --port 8000 --reload
```

### Example `curl` Requests

**Health Check:**
```bash
curl -s http://localhost:8000/health | jq
```

**Diagnose a Customer Onboarding Log (with raw secrets safely scrubbed):**
```bash
curl -s -X POST http://localhost:8000/diagnose \
  -H "Content-Type: application/json" \
  -d '{
    "customer_id": "acme-fintech-042",
    "environment": "production",
    "raw_log": "2026-12-26T10:12:00Z ERROR ERR_SAML_ACS_MISMATCH user=admin@fintech.io Authorization: Bearer acme_live_998877665544332211 Destination https://auth.acmecloud.io/v1/sso/acs/ did not match SP ACS URL"
  }' | jq
```

**Reindex Setup Guides (`docs/*.md`) & Refresh Gemini CAG Cache:**
```bash
curl -s -X POST http://localhost:8000/docs/reindex | jq
```

**Cache & CAG Telemetry:**
```bash
curl -s http://localhost:8000/cache/stats | jq
```

## Running the MCP Server (SDK v2)

```bash
# Stdio transport (for IDE / Claude / Gemini MCP clients)
uv run python -m app.mcp_server --transport stdio

# Streamable HTTP transport
uv run python -m app.mcp_server --transport streamable-http
```

### Example MCP Client Configuration

```json
{
  "mcpServers": {
    "onboarding-blocker-agent": {
      "command": "uv",
      "args": [
        "--directory",
        "D:/fde-lab/projects/onboarding-blocker-agent",
        "run",
        "python",
        "-m",
        "app.mcp_server"
      ]
    }
  }
}
```

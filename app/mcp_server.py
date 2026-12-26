"""Typed MCP Server using MCP Python SDK v2 (`MCPServer`, NOT legacy `FastMCP`)."""

from __future__ import annotations

import argparse
from typing import Literal

from mcp.server.mcpserver import MCPServer

from app.cache_rag import get_rag_cache_manager
from app.graph import run_diagnosis
from app.redactor import redact_text
from app.schemas import BlockerCategory, DiagnoseRequest, EnvironmentName

mcp = MCPServer(
    "onboarding-blocker-agent",
    version="1.0.0",
)


@mcp.tool()
def diagnose_onboarding_blocker(
    customer_id: str,
    raw_log: str,
    environment: EnvironmentName = "production",
    integration_hint: BlockerCategory | None = None,
    thread_id: str | None = None,
) -> dict:
    """Diagnose a B2B customer onboarding blocker log with deterministic PII redaction and verified citations."""
    request = DiagnoseRequest(
        customer_id=customer_id,
        raw_log=raw_log,
        environment=environment,
        integration_hint=integration_hint,
        thread_id=thread_id,
    )
    response = run_diagnosis(request)
    return response.model_dump()


@mcp.tool()
def redact_customer_log(raw_log: str) -> dict:
    """Deterministically strip all PII, API keys, JWTs, PEM keys, and secrets from a raw customer log (no LLM)."""
    return redact_text(raw_log).model_dump()


@mcp.tool()
def search_setup_docs(
    query: str,
    category: BlockerCategory | None = None,
    top_k: int = 4,
) -> list[dict]:
    """Search grounded AcmeCloud onboarding setup guides via Redis Vector Store or in-memory BM25/cosine RAG."""
    manager = get_rag_cache_manager()
    chunks = manager.retrieve(query=query, category=category, top_k=max(1, min(top_k, 10)))
    return [chunk.model_dump() for chunk in chunks]


@mcp.tool()
def get_cache_stats() -> dict:
    """Return live Redis / fallback cache hit metrics, indexed doc chunks, and Gemini CAG status."""
    manager = get_rag_cache_manager()
    return manager.get_stats().model_dump()


def main() -> None:
    """CLI entry point for `uv run onboarding-mcp`."""
    parser = argparse.ArgumentParser(description="Run the Onboarding Blocker Agent MCP Server (SDK v2).")
    parser.add_argument(
        "--transport",
        choices=["stdio", "streamable-http"],
        default="stdio",
        help="MCP transport protocol (default: stdio).",
    )
    args = parser.parse_args()
    transport: Literal["stdio", "streamable-http"] = args.transport
    mcp.run(transport=transport)


if __name__ == "__main__":
    main()

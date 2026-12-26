"""In-memory verification of the MCP Python SDK v2 MCPServer tools."""

from __future__ import annotations

import json

import pytest

from app.cache_rag import reset_rag_cache_manager
from app.mcp_server import mcp


@pytest.mark.asyncio
async def test_mcp_lists_all_typed_tools() -> None:
    tools = await mcp.list_tools()
    tool_names = {tool.name for tool in tools}

    expected = {
        "diagnose_onboarding_blocker",
        "redact_customer_log",
        "search_setup_docs",
        "get_cache_stats",
    }
    assert expected.issubset(tool_names)


@pytest.mark.asyncio
async def test_mcp_redact_and_diagnose_tools_in_memory() -> None:
    reset_rag_cache_manager()

    # 1. Verify redact_customer_log tool
    redact_res = await mcp.call_tool(
        "redact_customer_log",
        {
            "raw_log": (
                "ERR_SAML_ACS_MISMATCH email=admin@client.org "
                "Authorization: Bearer acme_live_secret1234567890"
            )
        },
    )
    redact_text_payload = _extract_json_payload(redact_res)
    assert redact_text_payload["total_redactions"] >= 2
    assert "admin@client.org" not in redact_text_payload["redacted_text"]
    assert "acme_live_secret1234567890" not in redact_text_payload["redacted_text"]

    # 2. Verify diagnose_onboarding_blocker tool
    diag_res = await mcp.call_tool(
        "diagnose_onboarding_blocker",
        {
            "customer_id": "mcp-tenant-01",
            "environment": "production",
            "raw_log": (
                "SAMLResponse rejected: ERR_SAML_ACS_MISMATCH "
                "Destination https://auth.acmecloud.io/v1/sso/acs/ mismatch."
            ),
        },
    )
    diag_payload = _extract_json_payload(diag_res)
    assert diag_payload["category"] == "sso"
    assert diag_payload["all_citations_verified"] is True
    assert "ERR_SAML_ACS_MISMATCH" in diag_payload["error_codes"]

    # 3. Verify search_setup_docs tool
    search_res = await mcp.call_tool(
        "search_setup_docs",
        {"query": "ERR_CORS_ORIGIN_BLOCKED Access-Control-Allow-Origin", "top_k": 2},
    )
    search_payload = _extract_json_payload(search_res)
    assert isinstance(search_payload, list)
    assert len(search_payload) >= 1
    assert search_payload[0]["source_file"] == "cors_and_networking.md"


def _extract_json_payload(call_result: object) -> object:
    """Extract parsed JSON payload from MCP SDK v2 CallToolResult."""
    # MCP SDK v2 CallToolResult may expose structured_content or content[0].text
    structured = getattr(call_result, "structured_content", None)
    if structured is not None:
        return structured.get("result", structured) if isinstance(structured, dict) else structured

    content = getattr(call_result, "content", None)
    if isinstance(content, list) and content:
        first = content[0]
        raw_text = getattr(first, "text", None)
        if isinstance(raw_text, str):
            return json.loads(raw_text)
    if isinstance(call_result, tuple) and call_result:
        first = call_result[0]
        if isinstance(first, list) and first and hasattr(first[0], "text"):
            return json.loads(first[0].text)
    raise AssertionError(f"Unexpected MCP CallToolResult shape: {call_result!r}")

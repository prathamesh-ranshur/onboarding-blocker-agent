"""FastAPI REST API tests including strict 422 validation and cache behavior."""

from __future__ import annotations

import pytest
from fastapi.testclient import TestClient

from app.cache_rag import reset_rag_cache_manager
from app.config import get_settings
from app.main import create_app


@pytest.fixture()
def client() -> TestClient:
    reset_rag_cache_manager()
    app = create_app()
    with TestClient(app) as test_client:
        yield test_client


def test_health_endpoint(client: TestClient) -> None:
    resp = client.get("/health")
    assert resp.status_code == 200
    body = resp.json()
    assert body["status"] == "ok"
    assert body["indexed_chunks"] > 0
    assert body["rag_backend"] in ("redis", "chroma", "memory_fallback")


def test_diagnose_strict_422_on_missing_or_invalid_fields(client: TestClient) -> None:
    # Missing required raw_log
    r1 = client.post("/diagnose", json={"customer_id": "cust-001"})
    assert r1.status_code == 422

    # Missing required customer_id
    r2 = client.post("/diagnose", json={"raw_log": "ERROR ERR_SAML_ACS_MISMATCH in SAMLResponse"})
    assert r2.status_code == 422

    # Too short raw_log (< 10 chars)
    r3 = client.post("/diagnose", json={"customer_id": "cust-001", "raw_log": "short"})
    assert r3.status_code == 422

    # Invalid environment enum
    r4 = client.post(
        "/diagnose",
        json={
            "customer_id": "cust-001",
            "environment": "local-dev",
            "raw_log": "ERROR ERR_WEBHOOK_SIG_INVALID signature failed",
        },
    )
    assert r4.status_code == 422

    # Extra unknown field forbidden by ConfigDict(extra="forbid")
    r5 = client.post(
        "/diagnose",
        json={
            "customer_id": "cust-001",
            "raw_log": "ERROR ERR_WEBHOOK_SIG_INVALID signature failed",
            "unexpected_field": "boom",
        },
    )
    assert r5.status_code == 422


def test_diagnose_redacts_secrets_verifies_citations_and_hits_cache(client: TestClient) -> None:
    payload = {
        "customer_id": "cust-fintech-99",
        "environment": "production",
        "raw_log": (
            "2026-12-26T11:00:00Z ERROR ERR_WEBHOOK_SIG_INVALID "
            "user=devops@fintech.io signing_secret=whsec_supersecret987654321 "
            "Receiver parsed JSON before HMAC-SHA256 verification on X-Acme-Signature."
        ),
    }

    first = client.post("/diagnose", json=payload)
    assert first.status_code == 200
    body1 = first.json()
    assert body1["category"] == "webhooks"
    assert body1["all_citations_verified"] is True
    assert body1["cache_hit"] is False
    assert body1["redaction_count"] >= 2
    assert "whsec_supersecret987654321" not in body1["redacted_log_preview"]
    assert "devops@fintech.io" not in body1["redacted_log_preview"]

    # Second identical request must hit exact cache
    second = client.post("/diagnose", json=payload)
    assert second.status_code == 200
    body2 = second.json()
    assert body2["cache_hit"] is True
    assert body2["cache_layer"] == "exact"

    stats = client.get("/cache/stats")
    assert stats.status_code == 200
    assert stats.json()["exact_hits"] >= 1


def test_docs_reindex_endpoint(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("ADMIN_API_KEY", "admin-key")
    get_settings.cache_clear()
    try:
        client = TestClient(create_app())
    finally:
        get_settings.cache_clear()
    resp = client.post("/docs/reindex", headers={"X-API-Key": "admin-key"})
    assert resp.status_code == 200
    body = resp.json()
    assert body["status"] == "reindexed"
    assert len(body["files_loaded"]) >= 6
    assert body["chunks_indexed"] >= 8

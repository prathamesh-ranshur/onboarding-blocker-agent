"""6 golden redacted setup log evaluation fixtures across all onboarding domains."""

from __future__ import annotations

from dataclasses import dataclass

import pytest

from app.cache_rag import reset_rag_cache_manager
from app.graph import run_diagnosis
from app.redactor import has_unredacted_secrets
from app.schemas import BlockerCategory, DiagnoseRequest, EnvironmentName, SeverityLevel


@dataclass(frozen=True)
class GoldenEvalCase:
    case_id: str
    customer_id: str
    environment: EnvironmentName
    raw_log: str
    expected_category: BlockerCategory
    expected_severity: SeverityLevel
    expected_error_code: str
    expected_source_file: str


GOLDEN_EVAL_CASES: tuple[GoldenEvalCase, ...] = (
    GoldenEvalCase(
        case_id="eval_01_saml_acs_mismatch",
        customer_id="cust-sso-01",
        environment="production",
        raw_log=(
            "2026-12-26T08:15:02Z [SSO] ERROR ERR_SAML_ACS_MISMATCH "
            "user=secops@northstar.io Okta SAMLResponse Destination "
            "'https://auth.acmecloud.io/v1/sso/acs/' failed Recipient validation."
        ),
        expected_category="sso",
        expected_severity="high",
        expected_error_code="ERR_SAML_ACS_MISMATCH",
        expected_source_file="sso_setup.md",
    ),
    GoldenEvalCase(
        case_id="eval_02_saml_clock_skew",
        customer_id="cust-sso-02",
        environment="production",
        raw_log=(
            "2026-12-26T08:22:19Z [SSO] ERROR ERR_SAML_CLOCK_SKEW "
            "ADFS assertion NotBefore is 245 seconds ahead of AcmeCloud UTC server time."
        ),
        expected_category="sso",
        expected_severity="medium",
        expected_error_code="ERR_SAML_CLOCK_SKEW",
        expected_source_file="sso_setup.md",
    ),
    GoldenEvalCase(
        case_id="eval_03_webhook_hmac_invalid",
        customer_id="cust-wh-03",
        environment="production",
        raw_log=(
            "2026-12-26T09:05:11Z [WEBHOOKS] 401 ERR_WEBHOOK_SIG_INVALID "
            "X-Acme-Signature mismatch using secret whsec_live_9876543210abcdef "
            "after json.dumps(req.json()) re-serialization."
        ),
        expected_category="webhooks",
        expected_severity="high",
        expected_error_code="ERR_WEBHOOK_SIG_INVALID",
        expected_source_file="webhooks.md",
    ),
    GoldenEvalCase(
        case_id="eval_04_webhook_504_timeout",
        customer_id="cust-wh-04",
        environment="production",
        raw_log=(
            "2026-12-26T09:30:44Z [WEBHOOKS] ERROR ERR_WEBHOOK_TIMEOUT_504 "
            "Endpoint https://hooks.customer-erp.example/acme exceeded 10s HTTP SLA "
            "while running synchronous SQL report generation."
        ),
        expected_category="webhooks",
        expected_severity="medium",
        expected_error_code="ERR_WEBHOOK_TIMEOUT_504",
        expected_source_file="webhooks.md",
    ),
    GoldenEvalCase(
        case_id="eval_05_api_insufficient_scope",
        customer_id="cust-auth-05",
        environment="production",
        raw_log=(
            "2026-12-26T10:11:03Z [API] 403 Forbidden ERR_INSUFFICIENT_SCOPE_403 "
            "Authorization: Bearer acme_live_445566778899001122 "
            "POST /v2/pipelines/sync requires pipelines:write scope."
        ),
        expected_category="api_auth",
        expected_severity="high",
        expected_error_code="ERR_INSUFFICIENT_SCOPE_403",
        expected_source_file="api_auth.md",
    ),
    GoldenEvalCase(
        case_id="eval_06_cors_origin_blocked",
        customer_id="cust-net-06",
        environment="production",
        raw_log=(
            "2026-12-26T10:45:00Z [BROWSER] ERROR ERR_CORS_ORIGIN_BLOCKED "
            "No 'Access-Control-Allow-Origin' header is present on the requested resource "
            "for Origin https://portal.enterprise-customer.io with credentials=include."
        ),
        expected_category="cors_networking",
        expected_severity="high",
        expected_error_code="ERR_CORS_ORIGIN_BLOCKED",
        expected_source_file="cors_and_networking.md",
    ),
)


@pytest.mark.parametrize("case", GOLDEN_EVAL_CASES, ids=lambda c: c.case_id)
def test_golden_onboarding_blocker_eval(case: GoldenEvalCase) -> None:
    reset_rag_cache_manager()

    response = run_diagnosis(
        DiagnoseRequest(
            customer_id=case.customer_id,
            environment=case.environment,
            raw_log=case.raw_log,
        )
    )

    assert response.category == case.expected_category
    assert response.severity == case.expected_severity
    assert case.expected_error_code in response.error_codes
    assert response.all_citations_verified is True
    assert len(response.citations) >= 1
    assert any(c.source_file == case.expected_source_file for c in response.citations)
    assert len(response.remediation_steps) >= 2
    assert not has_unredacted_secrets(response.redacted_log_preview)
    assert response.escalate_to_human is False


def test_citation_verifier_ignores_stripped_backticks() -> None:
    from app.agents import citation_verifier_node
    from app.cache_rag import get_rag_cache_manager

    reset_rag_cache_manager()
    chunks = get_rag_cache_manager().retrieve("ERR_WEBHOOK_SIG_INVALID")
    result = citation_verifier_node(
        {
            "citations": [
                {
                    "source_file": "webhooks.md",
                    "section": "Error: ERR_WEBHOOK_SIG_INVALID",
                    "quote": (
                        "The most common root cause is parsing and re-serializing JSON "
                        "(json.dumps(req.json())) before computing the HMAC instead of "
                        "reading the raw request body bytes, which alters key ordering or whitespace."
                    ),
                }
            ],
            "retrieved_chunks": [c.model_dump() for c in chunks],
            "root_cause": "The receiver re-serializes the JSON before computing the HMAC digest.",
            "remediation_steps": ["Compute the HMAC over the raw request body bytes."],
            "retry_count": 0,
            "escalate_to_human": False,
        }
    )

    assert result["all_citations_verified"] is True
    assert result["citations"][0]["verified"] is True
    assert result["escalate_to_human"] is False


def test_eval_rate_limits_doc_cited() -> None:
    from fastapi.testclient import TestClient

    from app.main import create_app

    reset_rag_cache_manager()
    client = TestClient(create_app())
    payload = {
        "customer_id": "acme-sync-04",
        "environment": "production",
        "raw_log": (
            '2026-12-26T14:40:11Z HTTP/1.1 429 Too Many Requests '
            '{"error": "rate_limit_exceeded", "retry_after_seconds": 12} '
            'X-RateLimit-Remaining: 0 during initial customer backfill.'
        ),
    }
    resp = client.post("/diagnose", json=payload)
    assert resp.status_code == 200
    data = resp.json()
    assert data["all_citations_verified"] is True
    cited_files = {c["source_file"] for c in data["citations"]}
    assert "rate_limits_and_quotas.md" in cited_files


def test_eval_tls_chain_doc_cited() -> None:
    from fastapi.testclient import TestClient

    from app.main import create_app

    reset_rag_cache_manager()
    client = TestClient(create_app())
    payload = {
        "customer_id": "initech-edge-02",
        "environment": "production",
        "raw_log": (
            "SSL certificate problem: unable to get local issuer certificate "
            "UNABLE_TO_VERIFY_LEAF_SIGNATURE on api.customer.example.com:443 "
            "works in desktop browsers but fails in curl and Python workers."
        ),
    }
    resp = client.post("/diagnose", json=payload)
    assert resp.status_code == 200
    data = resp.json()
    assert data["all_citations_verified"] is True
    cited_files = {c["source_file"] for c in data["citations"]}
    assert "tls_certificates_and_dns.md" in cited_files

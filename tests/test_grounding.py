"""Relevance gate and citation support checks."""

from __future__ import annotations

from types import SimpleNamespace

import pytest

from app import agents
from app.agents import citation_verifier_node
from app.cache_rag import get_rag_cache_manager
from app.config import get_settings
from app.graph import run_diagnosis
from app.grounding import extract_error_codes
from app.schemas import CitationItem, DiagnoseRequest, SpecialistDiagnosis

IRRELEVANT_LOGS = (
    "My office printer is out of paper and the coffee machine is broken",
    "Customer says invoice PDF shows the wrong company logo",
    "Database migration failed: column user_id does not exist",
    "2026-12-26T10:00:00Z ERROR java.lang.NullPointerException at com.app.Main.run(Main.java:42)",
    "npm ERR! code ERESOLVE unable to resolve dependency tree react@18",
    "CSV import error: row 15 has an invalid date format in column start_date",
    "ERR_PAYMENT_DECLINED card issuer rejected the transaction for order 5512",
    "PostgreSQL connection pool exhausted: too many clients already",
    # Written after the thresholds were chosen:
    "Warehouse scanner battery drains overnight even when it is switched off",
    "Traceback (most recent call last): KeyError: 'total_price' in checkout.py line 88",
    "The translated French emails contain spelling mistakes in the footer",
    "kubectl: pod checkout-7f9 is in CrashLoopBackOff, back-off restarting failed container",
)

RELEVANT_LOGS = (
    ("Users bounce back to Okta after login, the assertion destination URL has a trailing slash",
     "sso_setup.md"),
    ("Azure sign-in says the reply URL does not match what was registered", "sso_setup.md"),
    # Written after the thresholds were chosen:
    ("Receiver parses JSON before checking the signature so the HMAC digest never matches",
     "webhooks.md"),
    ("Browser preflight OPTIONS request returns 405 and the Access-Control headers are missing",
     "cors_and_networking.md"),
)


def _diagnose(log: str):
    return run_diagnosis(DiagnoseRequest(customer_id="c1", raw_log=log))


@pytest.mark.parametrize("log", IRRELEVANT_LOGS)
def test_unrelated_logs_escalate_instead_of_guessing(log: str) -> None:
    res = _diagnose(log)
    assert res.escalate_to_human is True
    assert res.all_citations_verified is False
    assert res.confidence == 0.0
    assert res.citations == []


@pytest.mark.parametrize(("log", "source_file"), RELEVANT_LOGS)
def test_relevant_logs_without_error_codes_still_get_an_answer(log: str, source_file: str) -> None:
    res = _diagnose(log)
    assert res.escalate_to_human is False
    assert res.all_citations_verified is True
    assert res.citations[0].source_file == source_file


def test_one_useful_line_survives_a_long_stack_trace() -> None:
    noise = [f"at com.vendor.module{i}.Handler{i}.process{i}(Handler{i}.java)" for i in range(200)]
    log = "\n".join([*noise, "SSL certificate problem: unable to get local issuer certificate"])
    query = "SSL certificate problem: unable to get local issuer certificate"
    chunks = get_rag_cache_manager().retrieve_relevant(log=log, query=query)
    assert chunks[0].source_file == "tls_certificates_and_dns.md"


def test_every_documented_error_code_is_answered_from_its_own_section() -> None:
    docs = get_rag_cache_manager().raw_docs.values()
    codes = {code for text in docs for code in extract_error_codes(text)}
    assert len(codes) >= 15
    for code in sorted(codes):
        res = _diagnose(f"2026-12-26 ERROR {code} seen in production")
        assert res.all_citations_verified is True, code
        assert res.escalate_to_human is False, code
        assert code in res.citations[0].section, code


GOOD_QUOTE = "Capture the unmodified raw request body bytes before any JSON middleware"
SECTION = "Error: ERR_WEBHOOK_SIG_INVALID"


def _verify(quote=GOOD_QUOTE, section=SECTION, source_file="webhooks.md", **state):
    chunks = get_rag_cache_manager().retrieve("ERR_WEBHOOK_SIG_INVALID", top_k=1)
    base = {
        "root_cause": "The webhook receiver parses JSON before it computes the HMAC signature.",
        "remediation_steps": ["Read the raw request body bytes first."],
        "citations": [{"source_file": source_file, "section": section, "quote": quote}],
        "retrieved_chunks": [c.model_dump() for c in chunks],
    }
    return citation_verifier_node({**base, **state})


def test_supported_diagnosis_is_verified() -> None:
    assert _verify()["all_citations_verified"] is True
    assert _verify(section=f"### {SECTION}")["all_citations_verified"] is True


@pytest.mark.parametrize(
    "changes",
    [
        {"quote": "error"},
        {"section": "the"},
        {"quote": "This sentence does not appear anywhere in the runbook"},
        # Real quote and section, but not from a chunk the model was shown:
        {
            "source_file": "sso_setup.md",
            "section": "Error: ERR_SAML_CLOCK_SKEW",
            "quote": "Synchronize the IdP host or ADFS server clock via NTP",
        },
        {"root_cause": "The moon is made of cheese"},
        {"remediation_steps": ["Read the raw request body bytes.", "Disable MFA for everyone"]},
        {"citations": []},
    ],
)
def test_ungrounded_diagnosis_is_not_verified(changes: dict) -> None:
    result = _verify(**changes)
    assert result["all_citations_verified"] is False
    assert _verify(**changes, retry_count=1)["escalate_to_human"] is True


def test_live_model_path_redacts_retries_once_then_escalates(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    prompts: list[str] = []
    fabricated = SpecialistDiagnosis(
        root_cause="The moon is made of cheese",
        remediation_steps=["Disable MFA for everyone"],
        citations=[CitationItem(source_file="webhooks.md", section=SECTION, quote=GOOD_QUOTE)],
    )
    structured = SimpleNamespace(invoke=lambda prompt: prompts.append(prompt) or fabricated)
    llm = SimpleNamespace(with_structured_output=lambda _schema: structured)
    monkeypatch.setenv("GOOGLE_API_KEY", "test-key")
    monkeypatch.setenv("ENABLE_CAG_CONTEXT_CACHE", "false")
    get_settings.cache_clear()
    monkeypatch.setattr(agents, "_build_pro_llm", lambda *_a, **_k: llm)

    def no_triage(_settings):
        raise RuntimeError("use deterministic triage")

    monkeypatch.setattr(agents, "_build_fast_llm", no_triage)

    res = _diagnose('ERR_WEBHOOK_SIG_INVALID {"password": "Hunter2Secret!"}')
    assert len(prompts) == 2
    assert all("Hunter2Secret!" not in p for p in prompts)
    assert "not supported by the cited section" in prompts[1]
    assert res.all_citations_verified is False
    assert res.escalate_to_human is True

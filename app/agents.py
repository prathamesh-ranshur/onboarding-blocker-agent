"""Specialist agent nodes, model tiering, and deterministic Python citation verification."""

from __future__ import annotations

import logging
import re
from typing import Any

from app.cache_rag import get_rag_cache_manager
from app.config import Settings, get_settings
from app.redactor import redact_text
from app.schemas import (
    AgentGraphState,
    BlockerCategory,
    CitationItem,
    SeverityLevel,
    SpecialistDiagnosis,
    TriageResult,
)
from app.security import check_prompt_injection, sanitize_output_fields

logger = logging.getLogger(__name__)

_ERROR_CODE_RE = re.compile(r"\bERR_[A-Z0-9_]{3,}\b")

_CATEGORY_KEYWORDS: dict[BlockerCategory, tuple[str, ...]] = {
    "sso": (
        "err_saml_",
        "err_oidc_",
        "saml",
        "assertion",
        "acs",
        "nameid",
        "idp",
        "okta",
        "entra",
        "oidc",
        "clock skew",
        "notbefore",
        "x.509",
    ),
    "webhooks": (
        "err_webhook_",
        "webhook",
        "x-acme-signature",
        "hmac",
        "whsec",
        "replay",
        "504",
        "delivery timeout",
        "x-acme-event-id",
    ),
    "api_auth": (
        "err_api_key_",
        "err_jwt_",
        "err_insufficient_scope",
        "err_rate_limit",
        "bearer",
        "x-acme-tenant-id",
        "401 unauthorized",
        "403 forbidden",
        "429 too many",
        "oauth",
        "scope",
        "audience",
        "revoked",
    ),
    "cors_networking": (
        "err_cors_",
        "err_tls_",
        "err_nat_egress",
        "access-control-allow-origin",
        "preflight",
        "cors",
        "tls",
        "ssl",
        "certificate",
        "zscaler",
        "netskope",
        "nat",
        "egress",
        "405 method not allowed",
    ),
}

_CRITICAL_CODES = {
    "ERR_SAML_CERT_EXPIRED",
    "ERR_API_KEY_REVOKED",
    "ERR_TLS_HANDSHAKE_CERT_CHAIN",
}
_HIGH_CODES = {
    "ERR_SAML_ACS_MISMATCH",
    "ERR_OIDC_REDIRECT_URI",
    "ERR_WEBHOOK_SIG_INVALID",
    "ERR_INSUFFICIENT_SCOPE_403",
    "ERR_JWT_AUDIENCE_MISMATCH",
    "ERR_CORS_ORIGIN_BLOCKED",
    "ERR_CORS_PREFLIGHT_405",
    "ERR_NAT_EGRESS_BLOCKED",
}


def _normalize_ws(text: str) -> str:
    return re.sub(r"\s+", " ", text.replace("`", "")).strip().lower()


def _extract_error_codes(text: str) -> list[str]:
    seen: list[str] = []
    for code in _ERROR_CODE_RE.findall(text):
        if code not in seen:
            seen.append(code)
    return seen


def _classify_deterministic(
    redacted_log: str,
    environment: str,
    hint: BlockerCategory | None,
) -> TriageResult:
    lower = redacted_log.lower()
    error_codes = _extract_error_codes(redacted_log)

    scores: dict[BlockerCategory, int] = {
        "sso": 0,
        "webhooks": 0,
        "api_auth": 0,
        "cors_networking": 0,
    }
    for cat, keywords in _CATEGORY_KEYWORDS.items():
        for kw in keywords:
            if kw in lower:
                scores[cat] += 3 if kw.startswith("err_") else 1

    best_cat: BlockerCategory = "unknown"
    best_score = 0
    for cat, score in scores.items():
        if score > best_score:
            best_score = score
            best_cat = cat

    if best_cat == "unknown" and hint is not None:
        best_cat = hint

    severity: SeverityLevel = "medium"
    if any(c in _CRITICAL_CODES for c in error_codes) and environment == "production":
        severity = "critical"
    elif any(c in _HIGH_CODES for c in error_codes) or (
        any(c in _CRITICAL_CODES for c in error_codes) and environment != "production"
    ):
        severity = "high"
    elif error_codes:
        severity = "medium"
    elif best_cat == "unknown":
        severity = "low"

    summary = (
        f"Detected {best_cat} onboarding blocker ({', '.join(error_codes)})"
        if error_codes
        else f"Classified customer setup log under {best_cat} subsystem."
    )
    return TriageResult(
        category=best_cat,
        severity=severity,
        error_codes=error_codes,
        summary=summary,
        needs_deep_diagnosis=True,
    )


def _extract_steps_and_command(chunk_content: str) -> tuple[str, list[str], str, str]:
    """Extract grounded root cause, numbered remediation steps, command, and verbatim quote."""
    lines = [line.strip() for line in chunk_content.splitlines() if line.strip()]
    root_cause_lines: list[str] = []
    steps: list[str] = []
    command_lines: list[str] = []
    in_code_block = False

    for line in lines:
        if line.startswith("```"):
            in_code_block = not in_code_block
            continue
        if in_code_block:
            command_lines.append(line)
            continue
        if line.startswith(("#", "**Remediation", "**Verification")):
            continue
        step_match = re.match(r"^\d+\.\s+(.+)$", line)
        if step_match:
            steps.append(step_match.group(1).strip())
        elif not steps:
            root_cause_lines.append(line)

    root_cause = " ".join(root_cause_lines).strip() or (
        lines[1] if len(lines) > 1 else chunk_content[:240].strip()
    )
    if not steps:
        steps = [
            "Verify tenant configuration against the cited AcmeCloud setup guide.",
            "Re-run the onboarding check after updating the mismatched configuration.",
        ]

    # Pick a clean verbatim substring directly from the chunk for guaranteed verification
    quote_candidate = ""
    for line in lines:
        if (
            not line.startswith("#")
            and not line.startswith("```")
            and not line.startswith("**")
            and len(line) >= 25
        ):
            quote_candidate = line[:160].strip()
            break
    if not quote_candidate:
        quote_candidate = chunk_content[:120].strip()

    verification_cmd = " && ".join(command_lines).strip()
    return root_cause, steps, verification_cmd, quote_candidate


def _build_fast_llm(settings: Settings) -> Any:
    from langchain_google_genai import ChatGoogleGenerativeAI

    return ChatGoogleGenerativeAI(
        model=settings.gemini_fast_model,
        google_api_key=settings.google_api_key,
        timeout=20,
        max_retries=1,
    )


def _build_pro_llm(settings: Settings, cached_content: str | None = None) -> Any:
    from langchain_google_genai import ChatGoogleGenerativeAI

    kwargs: dict[str, Any] = {
        "model": settings.gemini_pro_model,
        "google_api_key": settings.google_api_key,
        "timeout": 25,
        "max_retries": 1,
    }
    if cached_content:
        kwargs["cached_content"] = cached_content
    return ChatGoogleGenerativeAI(**kwargs)

# ---------------------------------------------------------------------------
# LangGraph Node Implementations
# ---------------------------------------------------------------------------


def redact_node(state: AgentGraphState) -> dict[str, Any]:
    """Node 1: Deterministic regex PII/secret scrubber (ZERO LLM calls)."""
    result = redact_text(state["raw_log"])
    return {
        "redacted_log": result.redacted_text,
        "redaction_count": result.total_redactions,
        "redaction_sha256": result.sha256_redacted,
        "retry_count": state.get("retry_count", 0),
    }


def cache_lookup_node(state: AgentGraphState) -> dict[str, Any]:
    """Node 2: Check Redis / in-memory exact + semantic cache using redacted log only."""
    manager = get_rag_cache_manager()
    exact_key = f"{state['environment']}:{state['redaction_sha256']}"
    cached, layer = manager.lookup_cache(exact_key=exact_key, query_text=state["redacted_log"])

    if cached is not None:
        return {
            **cached,
            "cache_hit": True,
            "cache_layer": layer,
        }
    return {
        "cache_hit": False,
        "cache_layer": "none",
    }


def triage_node(state: AgentGraphState) -> dict[str, Any]:
    """Node 3: Fast-tier triage agent (GEMINI_FAST_MODEL or deterministic fallback)."""
    guard = check_prompt_injection(state["redacted_log"])
    if not guard.allowed:
        return {
            "category": "unknown",
            "severity": "high",
            "error_codes": [],
            "triage_summary": guard.reason,
            "needs_deep_diagnosis": False,
            "root_cause": guard.reason,
            "remediation_steps": [
                "Remove embedded instruction-override or secret-exfiltration text and resubmit only the raw technical error.",
                "Escalate to a human FDE if this log originated from an untrusted source.",
            ],
            "verification_command": "",
            "citations": [],
            "all_citations_verified": False,
            "model_used": "guardrail-blocked",
            "confidence": 0.0,
            "escalate_to_human": True,
        }

    settings = get_settings()
    redacted_log = state["redacted_log"]
    environment = state["environment"]
    hint = state.get("integration_hint")

    if settings.llm_enabled:
        try:
            llm = _build_fast_llm(settings).with_structured_output(TriageResult)
            prompt = (
                "Classify this redacted B2B customer onboarding log into one of "
                "[sso, webhooks, api_auth, cors_networking, unknown]. "
                "Extract all ERR_* codes, assign severity [critical, high, medium, low], "
                "and write a one-sentence summary.\n\n"
                f"Environment: {environment}\n"
                f"Hint: {hint or 'none'}\n"
                f"Redacted Log:\n{redacted_log}"
            )
            triage: TriageResult = llm.invoke(prompt)
            return {
                "category": triage.category,
                "severity": triage.severity,
                "error_codes": triage.error_codes,
                "triage_summary": triage.summary,
                "needs_deep_diagnosis": triage.needs_deep_diagnosis,
            }
        except Exception as exc:
            logger.warning("Fast-tier LLM triage failed (%s); falling back to deterministic triage.", exc)

    triage = _classify_deterministic(redacted_log, environment, hint)
    return {
        "category": triage.category,
        "severity": triage.severity,
        "error_codes": triage.error_codes,
        "triage_summary": triage.summary,
        "needs_deep_diagnosis": triage.needs_deep_diagnosis,
    }


def retrieve_node(state: AgentGraphState) -> dict[str, Any]:
    """Node 4: Hybrid RAG retrieval grounded in AcmeCloud setup docs."""
    manager = get_rag_cache_manager()
    error_codes = " ".join(state.get("error_codes", []))
    query = f"{error_codes} {state.get('triage_summary', '')} {state['redacted_log'][:600]}".strip()
    chunks = manager.retrieve(query=query, category=state.get("category"))
    return {
        "retrieved_chunks": [c.model_dump() for c in chunks],
    }


def _run_specialist(domain_label: str, state: AgentGraphState) -> dict[str, Any]:
    """Shared specialist execution supporting Gemini Pro (with CAG) or grounded fallback."""
    settings = get_settings()
    manager = get_rag_cache_manager()
    chunks = state.get("retrieved_chunks", [])
    feedback = state.get("verification_feedback", "")

    if settings.llm_enabled:
        try:
            use_cag = manager.cag_status == "active" and manager.cag_cache_name
            llm = _build_pro_llm(
                settings,
                cached_content=manager.cag_cache_name if use_cag else None,
            ).with_structured_output(SpecialistDiagnosis)

            context_block = "\n\n".join(
                f"[source_file={c['source_file']} | section={c['section']}]\n{c['content']}"
                for c in chunks
            )
            user_prompt = (
                f"Specialist Domain: {domain_label}\n"
                f"Environment: {state['environment']}\n"
                f"Detected Error Codes: {state.get('error_codes', [])}\n"
                f"Redacted Customer Log:\n{state['redacted_log']}\n\n"
                f"Retrieved Documentation Context:\n{context_block}\n\n"
                "Provide root_cause, step-by-step remediation_steps, verification_command, "
                "and citations containing EXACT source_file, section, and verbatim quote "
                "copied word-for-word from the documentation."
            )
            if feedback:
                user_prompt += f"\n\nPrevious citation verification failed: {feedback}. Fix all quotes to be exact verbatim substrings."

            diagnosis: SpecialistDiagnosis = llm.invoke(user_prompt)
            return {
                "root_cause": diagnosis.root_cause,
                "remediation_steps": diagnosis.remediation_steps,
                "verification_command": diagnosis.verification_command,
                "citations": [c.model_dump() for c in diagnosis.citations],
                "confidence": diagnosis.confidence,
                "model_used": settings.gemini_pro_model,
                "cache_layer": "cag" if use_cag else state.get("cache_layer", "none"),
            }
        except Exception as exc:
            logger.warning(
                "Gemini Pro specialist (%s) failed (%s); using grounded deterministic extractor.",
                domain_label,
                exc,
            )

    # Grounded deterministic fallback using top retrieved chunk(s)
    if not chunks:
        return {
            "root_cause": (
                "Unable to match the customer log to a known AcmeCloud setup guide error code. "
                "Manual FDE triage is required."
            ),
            "remediation_steps": [
                "Request full un-truncated HTTP response headers and correlation ID from the customer.",
                "Verify tenant environment and integration configuration in AcmeCloud Admin Console.",
            ],
            "verification_command": "",
            "citations": [],
            "confidence": 0.35,
            "model_used": "offline-deterministic-fallback",
            "escalate_to_human": True,
        }

    top_chunk = chunks[0]
    root_cause, steps, cmd, quote = _extract_steps_and_command(top_chunk["content"])
    citations = [
        CitationItem(
            source_file=top_chunk["source_file"],
            section=top_chunk["section"],
            quote=quote,
            verified=False,
        ).model_dump()
    ]
    return {
        "root_cause": root_cause,
        "remediation_steps": steps,
        "verification_command": cmd,
        "citations": citations,
        "confidence": 0.92 if state.get("error_codes") else 0.78,
        "model_used": "offline-deterministic-fallback",
    }


def sso_specialist_node(state: AgentGraphState) -> dict[str, Any]:
    return _run_specialist("SSO (SAML 2.0 & OIDC)", state)


def webhooks_specialist_node(state: AgentGraphState) -> dict[str, Any]:
    return _run_specialist("Webhooks & HMAC Delivery", state)


def api_auth_specialist_node(state: AgentGraphState) -> dict[str, Any]:
    return _run_specialist("API Authentication & Scopes", state)


def cors_network_specialist_node(state: AgentGraphState) -> dict[str, Any]:
    return _run_specialist("CORS, TLS & Enterprise Networking", state)


def general_specialist_node(state: AgentGraphState) -> dict[str, Any]:
    return _run_specialist("General B2B Onboarding", state)


def citation_verifier_node(state: AgentGraphState) -> dict[str, Any]:
    """Node 6: 100% deterministic Python citation verifier (NO LLM)."""
    manager = get_rag_cache_manager()
    raw_citations = state.get("citations", [])

    verified_list: list[dict[str, Any]] = []
    failures: list[str] = []

    for item in raw_citations:
        src = item.get("source_file", "")
        section = item.get("section", "")
        quote = item.get("quote", "")

        doc_text = manager.raw_docs.get(src)
        if doc_text is None:
            failures.append(f"Unknown source_file '{src}'")
            verified_list.append({**item, "verified": False})
            continue

        norm_doc = _normalize_ws(doc_text)
        norm_quote = _normalize_ws(quote)
        valid_sections = {_normalize_ws(s) for s in manager.doc_sections.get(src, [])}

        quote_ok = bool(norm_quote) and norm_quote in norm_doc
        section_ok = (not valid_sections) or (_normalize_ws(section) in valid_sections) or (
            _normalize_ws(section) in norm_doc
        )

        is_valid = quote_ok and section_ok
        if not is_valid:
            failures.append(f"Quote or section mismatch in '{src}' ('{section}')")
        verified_list.append({**item, "verified": is_valid})

    all_verified = bool(verified_list) and all(c["verified"] for c in verified_list)
    retry_count = state.get("retry_count", 0)
    escalate = state.get("escalate_to_human", False) or (not all_verified and retry_count >= 1)

    clean_rc, clean_steps, clean_cmd, output_flagged = sanitize_output_fields(
        state.get("root_cause", ""),
        state.get("remediation_steps", []),
        state.get("verification_command", ""),
    )
    if output_flagged:
        escalate = True

    return {
        "root_cause": clean_rc,
        "remediation_steps": clean_steps,
        "verification_command": clean_cmd,
        "citations": verified_list,
        "all_citations_verified": all_verified,
        "verification_feedback": "; ".join(failures),
        "retry_count": retry_count + (0 if all_verified else 1),
        "escalate_to_human": escalate,
    }


def cache_store_node(state: AgentGraphState) -> dict[str, Any]:
    """Node 7: Persist verified diagnosis into exact + semantic cache."""
    if not state.get("all_citations_verified", False):
        return {}

    manager = get_rag_cache_manager()
    exact_key = f"{state['environment']}:{state['redaction_sha256']}"
    cacheable = {
        "category": state["category"],
        "severity": state["severity"],
        "error_codes": state.get("error_codes", []),
        "root_cause": state["root_cause"],
        "remediation_steps": state["remediation_steps"],
        "verification_command": state.get("verification_command", ""),
        "citations": state.get("citations", []),
        "all_citations_verified": state["all_citations_verified"],
        "model_used": state.get("model_used", "unknown"),
        "confidence": state.get("confidence", 0.85),
        "escalate_to_human": state.get("escalate_to_human", False),
    }
    manager.store_cache(
        exact_key=exact_key,
        query_text=state["redacted_log"],
        payload=cacheable,
    )
    return {}

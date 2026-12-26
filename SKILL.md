---
name: onboarding-blocker-agent
description: Triage, diagnose, and remediate B2B customer onboarding blockers across SSO, Webhooks, API Auth, and CORS/Networking with zero PII leakage and verified documentation citations.
version: 1.0.0
tags:
  - fde
  - b2b-onboarding
  - multi-agent
  - rag-cag
  - redis
tools:
  - diagnose_onboarding_blocker
  - redact_customer_log
  - search_setup_docs
  - get_cache_stats
---

# B2B Onboarding Blocker Triage Rubric

## 1. Zero-Trust PII & Secret Hygiene (Mandatory Gate)
- Every raw customer setup log **must** pass through deterministic regex redaction (`app/redactor.py`) before any LLM call, semantic cache lookup, or log persistence.
- Never echo raw API keys (`acme_live_*`, `sk-*`, `AKIA*`), JWTs, PEM private keys, webhook secrets (`whsec_*`), passwords, emails, SSNs, or card numbers.

## 2. Blocker Classification & Routing
| Category | Primary Signals | Specialist Node |
| :--- | :--- | :--- |
| `sso` | `ERR_SAML_*`, `ERR_OIDC_*`, ACS URL, NameID, IdP certificate, clock skew | `sso_specialist` |
| `webhooks` | `ERR_WEBHOOK_*`, `X-Acme-Signature`, HMAC-SHA256, 504 timeout, replay window | `webhooks_specialist` |
| `api_auth` | `ERR_API_KEY_*`, `ERR_JWT_*`, `ERR_INSUFFICIENT_SCOPE_403`, `ERR_RATE_LIMIT_429`, Bearer token | `api_auth_specialist` |
| `cors_networking` | `ERR_CORS_*`, `ERR_TLS_*`, `ERR_NAT_EGRESS_BLOCKED`, preflight `OPTIONS`, NAT IP allowlist | `cors_network_specialist` |

## 3. Severity Matrix
- **critical**: Production outage or complete login/auth lockout (`ERR_SAML_CERT_EXPIRED`, `ERR_API_KEY_REVOKED`, `ERR_TLS_HANDSHAKE_CERT_CHAIN` in `production`).
- **high**: Integration broken during active go-live (`ERR_SAML_ACS_MISMATCH`, `ERR_WEBHOOK_SIG_INVALID`, `ERR_INSUFFICIENT_SCOPE_403`, `ERR_CORS_ORIGIN_BLOCKED`).
- **medium**: Intermittent failures, timeouts, or staging/sandbox blockers (`ERR_WEBHOOK_TIMEOUT_504`, `ERR_SAML_CLOCK_SKEW`, `ERR_RATE_LIMIT_429`).
- **low**: Non-blocking configuration warnings or informational queries.

## 4. Grounding & Citation Verification Policy
- Every diagnosis must include at least one citation referencing a real file in `docs/`, an exact section heading, and a verbatim substring from that document.
- Python verification (`citation_verifier_node`) validates every citation deterministically.
- If any citation fails verification after one automated retry, set `escalate_to_human = true` and flag the response for FDE review.

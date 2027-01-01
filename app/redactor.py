"""Deterministic regex PII and secret scrubber.

CRITICAL SECURITY INVARIANT:
This module uses zero LLM calls. Every raw customer log must pass through
`redact_text` before any embedding, cache lookup, or LLM invocation.
"""

from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass

from app.schemas import RedactionEvent, RedactionResult


@dataclass(frozen=True)
class RedactionRule:
    """Single ordered regex redaction rule."""

    name: str
    pattern: re.Pattern[str]
    placeholder: str


# Optional quote around a key or value, including the escaped form found in logged JSON (\\").
_Q = r"""(?:\\?["'])?"""

# Key names whose value is always a secret. A bounded prefix covers names such as
# `aws_secret_access_key` and `DB_PASSWORD`; optional separators cover camelCase.
_SECRET_KEY = (
    r"(?<![A-Za-z0-9])[A-Za-z0-9_\-.]{0,40}?"
    r"(?:password|passwd|passphrase|pwd|client[_-]?secret|api[_-]?key|api[_-]?secret|"
    r"secret[_-]?key|secret[_-]?access[_-]?key|signing[_-]?secret|webhook[_-]?secret|"
    r"private[_-]?key|(?:access|refresh|id|auth|session|bearer)[_-]?token|"
    r"session[_-]?id|jsessionid|phpsessid)"
)

# Ordered from most specific/multi-line secrets to narrower PII patterns.
REDACTION_RULES: tuple[RedactionRule, ...] = (
    RedactionRule(
        name="pem_private_key",
        pattern=re.compile(
            r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----",
            re.MULTILINE,
        ),
        placeholder="[REDACTED_PRIVATE_KEY]",
    ),
    RedactionRule(
        # Log truncated before the END marker: consume the header and the base64 that follows.
        name="pem_private_key_truncated",
        pattern=re.compile(
            r"-----BEGIN [A-Z0-9 ]{0,40}PRIVATE KEY-----"
            r"(?:\s*(?:Proc-Type|DEK-Info):[^\n]*)*"
            r"(?:(?:\s|\\[rn])*[A-Za-z0-9+/=]{12,})?"
            r"(?:(?:\s|\\[rn])+[A-Za-z0-9+/=]{12,})*"
        ),
        placeholder="[REDACTED_PRIVATE_KEY]",
    ),
    RedactionRule(
        name="saml_message",
        pattern=re.compile(
            rf"(?i)(\bSAML(?:Response|Request|art){_Q}\s*[:=]\s*{_Q})"
            r"(?=[A-Za-z+/=%_\-]{0,200}\d)[A-Za-z0-9+/=%_\-]{20,}"
        ),
        placeholder=r"\1[REDACTED_SAML_MESSAGE]",
    ),
    RedactionRule(
        name="cookie_header",
        pattern=re.compile(
            rf"(?i)(\b(?:set-)?cookie{_Q}\s*[:=]\s*{_Q})"
            r"[^\s=;,\"'\[]+=[^\s;,\"']*(?:;\s*[^\s=;,\"']+(?:=[^\s;,\"']*)?)*"
        ),
        placeholder=r"\1[REDACTED_COOKIE]",
    ),
    RedactionRule(
        name="url_credentials",
        pattern=re.compile(
            r"(?i)(\b[a-z][a-z0-9+.\-]{1,20}://[^\s:/@]{0,64}:)(?!\[REDACTED_)[^\s/]{1,200}(?=@)"
        ),
        placeholder=r"\1[REDACTED_SECRET]",
    ),
    RedactionRule(
        name="jwt_token",
        pattern=re.compile(
            r"\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b"
        ),
        placeholder="[REDACTED_JWT]",
    ),
    RedactionRule(
        name="acme_api_key",
        pattern=re.compile(r"\bacme_(?:live|test)_[A-Za-z0-9_\-]{8,}\b"),
        placeholder="[REDACTED_ACME_API_KEY]",
    ),
    RedactionRule(
        name="webhook_signing_secret",
        pattern=re.compile(r"\bwhsec_[A-Za-z0-9_\-]{8,}\b"),
        placeholder="[REDACTED_WEBHOOK_SECRET]",
    ),
    RedactionRule(
        name="aws_access_key",
        pattern=re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"),
        placeholder="[REDACTED_AWS_KEY]",
    ),
    RedactionRule(
        name="google_api_key",
        pattern=re.compile(r"\bAIza[0-9A-Za-z\-_]{35}\b"),
        placeholder="[REDACTED_GOOGLE_API_KEY]",
    ),
    RedactionRule(
        name="stripe_key",
        pattern=re.compile(r"\b(?:sk|rk|pk)_(?:live|test)_[A-Za-z0-9]{8,}\b"),
        placeholder="[REDACTED_STRIPE_KEY]",
    ),
    RedactionRule(
        name="openai_or_generic_sk_key",
        pattern=re.compile(r"\bsk-(?:proj-)?[A-Za-z0-9_\-]{16,}\b"),
        placeholder="[REDACTED_API_KEY]",
    ),
    RedactionRule(
        name="github_token",
        pattern=re.compile(r"\b(?:ghp|gho|ghs|github_pat)_[A-Za-z0-9_]{20,}\b"),
        placeholder="[REDACTED_GITHUB_TOKEN]",
    ),
    RedactionRule(
        name="slack_token",
        pattern=re.compile(r"\bxox[baprs]-[A-Za-z0-9\-]{10,}\b"),
        placeholder="[REDACTED_SLACK_TOKEN]",
    ),
    RedactionRule(
        name="authorization_bearer_header",
        pattern=re.compile(
            rf"(?i)(Authorization{_Q}\s*[:=]\s*{_Q}(?:Bearer|Basic|Token)\s+)"
            r"(?!\[REDACTED_)([A-Za-z0-9._~\-+/=]{8,})"
        ),
        placeholder=r"\1[REDACTED_AUTH_TOKEN]",
    ),
    RedactionRule(
        # Requires a digit so prose such as "Bearer authentication-required" survives.
        name="bare_bearer_token",
        pattern=re.compile(
            r"(?i)(\bBearer\s+)(?=[A-Za-z._~\-+/=]{0,200}\d)[A-Za-z0-9._~\-+/=]{16,}"
        ),
        placeholder=r"\1[REDACTED_AUTH_TOKEN]",
    ),
    RedactionRule(
        # Quoted values run to the closing quote, so spaces, punctuation and \\" are covered.
        name="secret_quoted_value",
        pattern=re.compile(
            rf"""(?i)({_SECRET_KEY}{_Q}\s*[:=]\s*(["']))(?!\[REDACTED_)"""
            r"""(?:\\[^\r\n]|(?!\2)[^\\\r\n])+"""
        ),
        placeholder=r"\1[REDACTED_SECRET]",
    ),
    RedactionRule(
        # Same, for JSON embedded in a string, where the delimiter itself is \\".
        name="secret_escaped_quoted_value",
        pattern=re.compile(
            rf"""(?i)({_SECRET_KEY}{_Q}\s*[:=]\s*\\["'])(?!\[REDACTED_)"""
            r"""(?:\\\\\\["']|(?!\\["'])[^\r\n])+"""
        ),
        placeholder=r"\1[REDACTED_SECRET]",
    ),
    RedactionRule(
        name="secret_kv_pair",
        pattern=re.compile(
            rf"(?i)({_SECRET_KEY}{_Q}\s*[:=]\s*)(?!\[REDACTED_)([^\s'\",;\[\]\}}&]{{4,}})"
        ),
        placeholder=r"\1[REDACTED_SECRET]",
    ),
    RedactionRule(
        name="ssn",
        pattern=re.compile(r"\b\d{3}-\d{2}-\d{4}\b"),
        placeholder="[REDACTED_SSN]",
    ),
    RedactionRule(
        name="email_address",
        pattern=re.compile(r"\b[A-Za-z0-9._%+\-]{1,64}@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}\b"),
        placeholder="[REDACTED_EMAIL]",
    ),
    RedactionRule(
        name="phone_number",
        pattern=re.compile(
            r"(?<!\d)(?:\+\d{1,3}[\s\-]?)?(?:\(\d{3}\)|\b\d{3})[\s\-]\d{3}[\s\-]\d{4}\b"
        ),
        placeholder="[REDACTED_PHONE]",
    ),
)

_CREDIT_CARD_RE = re.compile(r"\b(?:\d[ \-]?){13,19}\b")


def _luhn_valid(digits: str) -> bool:
    """Return True if a digit string passes the Luhn checksum."""
    if not (13 <= len(digits) <= 19) or not digits.isdigit():
        return False
    total = 0
    reverse_digits = digits[::-1]
    for idx, ch in enumerate(reverse_digits):
        n = int(ch)
        if idx % 2 == 1:
            n *= 2
            if n > 9:
                n -= 9
        total += n
    return total % 10 == 0


def _redact_credit_cards(text: str) -> tuple[str, int]:
    """Deterministically scrub Luhn-valid payment card numbers."""
    count = 0

    def _replace(match: re.Match[str]) -> str:
        nonlocal count
        raw = match.group(0)
        digits = re.sub(r"[^0-9]", "", raw)
        if _luhn_valid(digits):
            count += 1
            return "[REDACTED_CARD]"
        return raw

    return _CREDIT_CARD_RE.sub(_replace, text), count


def redact_text(raw_text: str) -> RedactionResult:
    """Deterministically strip all PII and secrets from a raw customer setup log."""
    scrubbed = raw_text
    events: list[RedactionEvent] = []
    total = 0

    for rule in REDACTION_RULES:
        scrubbed, n = rule.pattern.subn(rule.placeholder, scrubbed)
        if n > 0:
            total += n
            clean_placeholder = re.sub(r"\\\d", "", rule.placeholder)
            events.append(
                RedactionEvent(
                    rule_name=rule.name,
                    placeholder=clean_placeholder,
                    count=n,
                )
            )

    scrubbed, card_count = _redact_credit_cards(scrubbed)
    if card_count > 0:
        total += card_count
        events.append(
            RedactionEvent(
                rule_name="credit_card",
                placeholder="[REDACTED_CARD]",
                count=card_count,
            )
        )

    digest = hashlib.sha256(scrubbed.encode("utf-8")).hexdigest()
    return RedactionResult(
        redacted_text=scrubbed,
        total_redactions=total,
        events=events,
        sha256_redacted=digest,
    )


def has_unredacted_secrets(text: str) -> bool:
    """Return True if any deterministic secret or PII pattern still matches `text`."""
    result = redact_text(text)
    return result.total_redactions > 0

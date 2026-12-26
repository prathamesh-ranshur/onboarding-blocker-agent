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
            r"(?i)(Authorization\s*:\s*(?:Bearer|Basic|Token)\s+)(?!\[REDACTED_)([A-Za-z0-9._\-+/=]{8,})"
        ),
        placeholder=r"\1[REDACTED_AUTH_TOKEN]",
    ),
    RedactionRule(
        name="secret_kv_pair",
        pattern=re.compile(
            r"(?i)(\b(?:password|passwd|pwd|client_secret|api_key|api_secret|secret_key|"
            r"signing_secret|access_token|refresh_token|private_key|x-api-key)"
            r"\s*[:=]\s*['\"]?)(?!\[REDACTED_)([^\s'\",;\[\]\}]{4,})(['\"]?)"
        ),
        placeholder=r"\1[REDACTED_SECRET]\3",
    ),
    RedactionRule(
        name="ssn",
        pattern=re.compile(r"\b\d{3}-\d{2}-\d{4}\b"),
        placeholder="[REDACTED_SSN]",
    ),
    RedactionRule(
        name="email_address",
        pattern=re.compile(r"\b[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}\b"),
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

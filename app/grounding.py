"""Deterministic (zero-LLM) checks that an answer is grounded in the runbooks.

These are lexical checks, not proof of correctness: they reject unrelated logs,
trivial quotes and advice that shares no vocabulary with the cited runbook section.
Failing a check escalates to a human, which is the safe direction to be wrong in.
"""

from __future__ import annotations

import re
from collections.abc import Callable, Iterable

# A log is relevant to a runbook section when the shared terms cover enough of the log
# (or of one of its lines) and are rare enough to be informative. Calibrated on the cases
# in tests/test_grounding.py; re-tune both on real, anonymised logs.
MIN_RELEVANCE_COVERAGE = 0.20
MIN_RELEVANCE_WEIGHT = 9.0
# Ranks any section documenting the exact error code above every other section.
ERROR_CODE_BONUS = 10_000.0

MIN_QUOTE_CHARS = 25
MIN_QUOTE_WORDS = 4

MIN_ROOT_CAUSE_SUPPORT = 0.30
MIN_STEP_SUPPORT = 0.20

_TOKEN_RE = re.compile(r"[a-z0-9_]+")
_PLACEHOLDER_RE = re.compile(r"\[REDACTED_[A-Z_]+\]")
_HTTP_ERROR_RE = re.compile(r"[45]\d\d")
_ERROR_CODE_RE = re.compile(r"\bERR_[A-Z0-9_]{3,}\b")
_STOPWORD_TEXT = (
    "a an and any are as at be been but by can could did do does for from get gets had has "
    "have how if in into is it its me my no not now of on or our out please so some than that "
    "the their them then there these they this to too up us was we were what when which who "
    "will with you your yet"
)
_STOPWORDS = frozenset(_STOPWORD_TEXT.split())


def extract_error_codes(text: str) -> list[str]:
    """Return unique ERR_* codes in order of appearance."""
    return list(dict.fromkeys(_ERROR_CODE_RE.findall(text)))


def normalize_text(text: str) -> str:
    """Collapse whitespace, drop backticks and lowercase, for verbatim comparison."""
    return re.sub(r"\s+", " ", text.replace("`", "")).strip().lower()


def content_terms(text: str) -> set[str]:
    """Informative terms: no stopwords, redaction placeholders or numbers except 4xx/5xx."""
    tokens = _TOKEN_RE.findall(_PLACEHOLDER_RE.sub(" ", text).lower())
    return {
        t
        for t in tokens
        if _HTTP_ERROR_RE.fullmatch(t)
        or (len(t) > 2 and not t.isdigit() and t not in _STOPWORDS)
    }


def relevance_score(log: str, chunk_text: str, idf: Callable[[str], float]) -> float:
    """Score how well a runbook section addresses the log; 0.0 means it does not."""
    chunk_terms = content_terms(chunk_text)
    best = 0.0
    # Scoring each line too keeps a long stack trace from drowning out the one useful line.
    for passage in (log, *log.splitlines()):
        terms = content_terms(passage)
        shared = sum(idf(t) for t in terms & chunk_terms)
        if (
            shared >= MIN_RELEVANCE_WEIGHT
            and shared / sum(idf(t) for t in terms) >= MIN_RELEVANCE_COVERAGE
        ):
            best = max(best, shared)
    if any(code.lower() in chunk_terms for code in extract_error_codes(log)):
        best += ERROR_CODE_BONUS
    return best


def is_substantive_quote(quote: str) -> bool:
    """Reject quotes such as "error" that match a document without supporting anything."""
    normalized = normalize_text(quote)
    return len(normalized) >= MIN_QUOTE_CHARS and len(normalized.split()) >= MIN_QUOTE_WORDS


def _stems(text: str) -> set[str]:
    # A crude prefix stem, so "rotating" still matches "rotate".
    return {t[:5] for t in content_terms(text)}


def _support(claim: str, evidence_stems: set[str]) -> float:
    stems = _stems(claim)
    return len(stems & evidence_stems) / len(stems) if stems else 0.0


def unsupported_claims(
    root_cause: str, remediation_steps: Iterable[str], evidence: str
) -> list[str]:
    """Return a description of every claim sharing too little vocabulary with the evidence."""
    evidence_stems = _stems(evidence)
    failures: list[str] = []
    if _support(root_cause, evidence_stems) < MIN_ROOT_CAUSE_SUPPORT:
        failures.append("root_cause is not supported by the cited section")
    failures.extend(
        f"remediation step {i} is not supported by the cited section"
        for i, step in enumerate(remediation_steps, start=1)
        if _support(step, evidence_stems) < MIN_STEP_SUPPORT
    )
    return failures

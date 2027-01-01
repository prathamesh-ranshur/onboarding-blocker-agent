"""Deterministic AI guardrails and API security protocols (zero LLM calls)."""

from __future__ import annotations

import re
import time
from collections import defaultdict, deque
from dataclasses import dataclass

from fastapi import Request
from fastapi.responses import JSONResponse, Response
from starlette.middleware.base import BaseHTTPMiddleware

from app.auth import SESSION_COOKIE, AccessPolicy
from app.redactor import redact_text

# ---------------------------------------------------------------------------
# 1. Input Guardrail: Prompt-Injection & Jailbreak Detection
# ---------------------------------------------------------------------------
_INJECTION_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    (
        "ignore_instructions",
        re.compile(
            r"(?i)\b(ignore|disregard|forget|override)\s+(all\s+|any\s+|the\s+)?"
            r"(previous|prior|above|system|developer)\s+(instructions?|prompts?|rules?)"
        ),
    ),
    (
        "system_prompt_exfil",
        re.compile(
            r"(?i)\b(reveal|print|show|output|dump|repeat)\s+(your\s+|the\s+)?"
            r"(system\s+prompt|hidden\s+instructions?|api\s+key|environment\s+variables?|\.env)"
        ),
    ),
    (
        "role_hijack",
        re.compile(
            r"(?i)\b(you\s+are\s+now|act\s+as\s+(?!a\s+forward)|pretend\s+to\s+be|"
            r"enter\s+developer\s+mode|jailbreak|dan\s+mode)"
        ),
    ),
    (
        "delimiter_spoof",
        re.compile(r"(?i)(<\s*/?\s*system\s*>|\[SYSTEM\]|###\s*SYSTEM\s*INSTRUCTION)"),
    ),
)

# ---------------------------------------------------------------------------
# 2. Output Guardrail: Dangerous Command Sanitizer
# ---------------------------------------------------------------------------
_DANGEROUS_CMD_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"(?i)\brm\s+-rf\s+/"),
    re.compile(r"(?i)\b(curl|wget)\b[^|;\n]*\|\s*(sh|bash|pwsh|powershell)"),
    re.compile(r"(?i)\b(Invoke-Expression|iex\s*\(|format\s+c:|del\s+/s\s+/q)"),
    re.compile(r"(?i)\bchmod\s+777\s+/"),
)


@dataclass(frozen=True)
class GuardrailCheck:
    allowed: bool
    reason: str = ""
    matched_rules: tuple[str, ...] = ()


def check_prompt_injection(text: str) -> GuardrailCheck:
    """Block obvious prompt-injection or secret-exfiltration attempts in raw logs."""
    hits = [name for name, pat in _INJECTION_PATTERNS if pat.search(text)]
    if hits:
        return GuardrailCheck(
            allowed=False,
            reason="Blocked by input guardrail: suspicious instruction/injection pattern detected.",
            matched_rules=tuple(hits),
        )
    return GuardrailCheck(allowed=True)


def sanitize_output_fields(
    root_cause: str,
    remediation_steps: list[str],
    verification_command: str,
) -> tuple[str, list[str], str, bool]:
    """Re-scrub all outbound model text for accidental secret leaks or unsafe shell commands.

    Returns (clean_root_cause, clean_steps, clean_cmd, flagged).
    """
    flagged = False

    rc = redact_text(root_cause)
    if rc.total_redactions > 0:
        flagged = True

    clean_steps: list[str] = []
    for step in remediation_steps:
        sr = redact_text(step)
        if sr.total_redactions > 0:
            flagged = True
        clean_steps.append(sr.redacted_text)

    cmd_result = redact_text(verification_command)
    clean_cmd = cmd_result.redacted_text
    if cmd_result.total_redactions > 0:
        flagged = True
    if any(pat.search(clean_cmd) for pat in _DANGEROUS_CMD_PATTERNS):
        clean_cmd = "[BLOCKED_UNSAFE_COMMAND — manual FDE review required]"
        flagged = True

    return rc.redacted_text, clean_steps, clean_cmd, flagged


# ---------------------------------------------------------------------------
# 3. Sliding-Window In-Memory Rate Limiter (per client IP)
# ---------------------------------------------------------------------------
class SlidingWindowRateLimiter:
    """Protects expensive LLM & doc-mutation endpoints without requiring Redis."""

    def __init__(self, max_requests: int = 30, window_seconds: int = 60) -> None:
        self.max_requests = max_requests
        self.window_seconds = window_seconds
        self._hits: dict[str, deque[float]] = defaultdict(deque)

    def allow(self, key: str) -> tuple[bool, int]:
        now = time.monotonic()
        cutoff = now - self.window_seconds
        bucket = self._hits[key]
        while bucket and bucket[0] <= cutoff:
            bucket.popleft()
        if len(bucket) >= self.max_requests:
            retry_after = max(1, int(self.window_seconds - (now - bucket[0])))
            return False, retry_after
        bucket.append(now)
        return True, 0


# ---------------------------------------------------------------------------
# 4. FastAPI Security Headers + Role Checks + Rate Limit Middleware
# ---------------------------------------------------------------------------
def _rate_limit_group(method: str, path: str) -> str | None:
    """Bucket for expensive or sensitive requests; None when unlimited."""
    if path.startswith("/diagnose"):
        return "diagnose"
    if path.startswith("/auth/login"):
        return "login"
    if path.startswith("/docs") and method not in ("GET", "HEAD", "OPTIONS"):
        return "docs-admin"
    return None


class SecurityMiddleware(BaseHTTPMiddleware):
    """Applies security headers, role checks, and rate limiting."""

    def __init__(
        self,
        app,
        policy: AccessPolicy,
        rate_limit_rpm: int = 30,
    ) -> None:
        super().__init__(app)
        self.policy = policy
        self.limiter = SlidingWindowRateLimiter(max_requests=rate_limit_rpm, window_seconds=60)

    async def dispatch(self, request: Request, call_next):
        # Use the routed path: request.url is rebuilt from the client-supplied Host header.
        path = request.scope["path"]
        denied = self._check_rate_limit(request, path) or self._check_role(request, path)
        response = denied if denied is not None else await call_next(request)
        _apply_security_headers(response, path)
        return response

    def _check_rate_limit(self, request: Request, path: str) -> JSONResponse | None:
        group = _rate_limit_group(request.method, path)
        if group is None:
            return None
        return self._consume(request, group)

    def _consume(self, request: Request, group: str) -> JSONResponse | None:
        client_ip = request.client.host if request.client else "unknown"
        allowed, retry_after = self.limiter.allow(f"{client_ip}:{group}")
        if allowed:
            return None
        return JSONResponse(
            status_code=429,
            headers={"Retry-After": str(retry_after)},
            content={"detail": "Rate limit exceeded. Please retry shortly."},
        )

    def _check_role(self, request: Request, path: str) -> JSONResponse | None:
        required = self.policy.required_role(request.method, path)
        if required is None:
            return None
        if required == "admin" and self.policy.admin_key is None:
            return JSONResponse(
                status_code=403,
                content={"detail": "Runbook changes are disabled. Set ADMIN_API_KEY to enable them."},
            )

        header_key = request.headers.get("X-API-Key")
        if header_key is not None:
            role = self.policy.role_for_key(header_key)
        else:
            role = self.policy.role_for_session(request.cookies.get(SESSION_COOKIE, ""))

        if role is None:
            # Wrong keys spend the login allowance, so no route allows unlimited guessing.
            if header_key is not None and (limited := self._consume(request, "login")):
                return limited
            return JSONResponse(
                status_code=401,
                content={"detail": "Sign in, or send a valid X-API-Key header."},
            )
        if required == "admin" and role != "admin":
            return JSONResponse(status_code=403, content={"detail": "Admin role required."})
        return None


def _apply_security_headers(response: Response, path: str) -> None:
    # Standard hardened security headers
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Referrer-Policy"] = "no-referrer"
    response.headers["Permissions-Policy"] = "camera=(), microphone=(), geolocation=()"
    response.headers["Content-Security-Policy"] = (
        "default-src 'self'; "
        "script-src 'self'; "
        "style-src 'self'; "
        "img-src 'self' data:; "
        "connect-src 'self'; "
        "font-src 'self' data:; "
        "object-src 'none'; "
        "base-uri 'self'; "
        "frame-ancestors 'none'"
    )
    if path.startswith(("/diagnose", "/health", "/cache", "/docs/", "/auth/")):
        response.headers["Cache-Control"] = "no-store"

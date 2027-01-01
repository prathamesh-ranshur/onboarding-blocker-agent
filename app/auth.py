"""Role-based access: shared user/admin keys, exchanged by the browser for a session cookie.

- API clients send a key in the `X-API-Key` header.
- The web UI posts the key once to `/auth/login` and then holds a signed, HttpOnly cookie, so
  page scripts never keep the key.

Runbook changes need the admin role and fail closed: with no `ADMIN_API_KEY` set nobody can
make them. Diagnosis needs the user role only when `APP_API_KEY` is set.
"""

from __future__ import annotations

import hashlib
import hmac
import time
from dataclasses import dataclass
from typing import Literal

Role = Literal["user", "admin"]

SESSION_COOKIE = "obo_session"
SESSION_TTL_SECONDS = 8 * 60 * 60

_SAFE_METHODS = frozenset({"GET", "HEAD", "OPTIONS"})
_USER_PREFIXES = ("/diagnose", "/docs/", "/cache/")


@dataclass(frozen=True)
class AccessPolicy:
    """Decides which role a request needs and which role a caller holds."""

    user_key: str | None = None
    admin_key: str | None = None

    @classmethod
    def from_keys(cls, user_key: str | None, admin_key: str | None) -> AccessPolicy:
        """Treat blank keys as unset."""
        return cls((user_key or "").strip() or None, (admin_key or "").strip() or None)

    def required_role(self, method: str, path: str) -> Role | None:
        """Return the role a request needs, or None when it is public."""
        if path.startswith("/docs") and method not in _SAFE_METHODS:
            return "admin"
        if self.user_key is not None and path.startswith(_USER_PREFIXES):
            return "user"
        return None

    def role_for_key(self, key: str) -> Role | None:
        """Return the role a key grants, using constant-time comparison."""
        for role in ("admin", "user"):
            expected = self._key(role)
            if expected and hmac.compare_digest(key.encode("utf-8"), expected.encode("utf-8")):
                return role
        return None

    def issue_session(self, role: Role) -> str:
        """Return a signed session token. Changing a role's key revokes its sessions."""
        expires = int(time.time()) + SESSION_TTL_SECONDS
        return f"{role}.{expires}.{self._sign(role, expires)}"

    def role_for_session(self, token: str) -> Role | None:
        """Return the role of a valid, unexpired session token."""
        try:
            role, expires_text, signature = token.split(".")
            expires = int(expires_text)
        except ValueError:
            return None
        if role not in ("user", "admin") or self._key(role) is None or expires <= time.time():
            return None
        expected = self._sign(role, expires)
        if not hmac.compare_digest(signature.encode("utf-8"), expected.encode("utf-8")):
            return None
        return role

    def _key(self, role: Role) -> str | None:
        return self.admin_key if role == "admin" else self.user_key

    def _sign(self, role: Role, expires: int) -> str:
        key = (self._key(role) or "").encode("utf-8")
        return hmac.new(key, f"session:{role}:{expires}".encode(), hashlib.sha256).hexdigest()

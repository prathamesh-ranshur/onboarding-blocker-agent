"""Role checks, session cookies and key-guessing limits."""

from __future__ import annotations

import pytest
from fastapi.testclient import TestClient

from app import auth
from app.auth import SESSION_COOKIE, AccessPolicy
from app.config import get_settings
from app.main import create_app

USER_KEY = "user-key-123"
ADMIN_KEY = "admin-key-456"
LOG = {"customer_id": "c1", "raw_log": "ERROR ERR_WEBHOOK_SIG_INVALID signature failed"}
DOC = {"filename": "../bad name.md", "content": "x" * 30}  # authorised, but rejected with 400


def _client(monkeypatch: pytest.MonkeyPatch, user: str = "", admin: str = "") -> TestClient:
    monkeypatch.setenv("APP_API_KEY", user)
    monkeypatch.setenv("ADMIN_API_KEY", admin)
    get_settings.cache_clear()
    return TestClient(create_app())


@pytest.mark.parametrize("user_key", ["", USER_KEY])
def test_runbook_changes_are_disabled_without_an_admin_key(
    monkeypatch: pytest.MonkeyPatch, user_key: str
) -> None:
    client = _client(monkeypatch, user=user_key)
    headers = {"X-API-Key": user_key} if user_key else {}
    assert client.post("/docs/upload", json=DOC, headers=headers).status_code == 403
    assert client.post("/docs/reindex", headers=headers).status_code == 403
    assert client.delete("/docs/webhooks.md", headers=headers).status_code == 403


def test_roles_via_header(monkeypatch: pytest.MonkeyPatch) -> None:
    client = _client(monkeypatch, user=USER_KEY, admin=ADMIN_KEY)
    user, admin = {"X-API-Key": USER_KEY}, {"X-API-Key": ADMIN_KEY}

    assert client.get("/health").status_code == 200
    for path in ("/docs/list", "/cache/stats"):
        assert client.get(path).status_code == 401
        assert client.get(path, headers=user).status_code == 200
    assert client.post("/diagnose", json=LOG).status_code == 401
    assert client.post("/diagnose", json=LOG, headers=user).status_code == 200
    assert client.post("/diagnose", json=LOG, headers=admin).status_code == 200

    assert client.post("/docs/upload", json=DOC).status_code == 401
    assert client.post("/docs/upload", json=DOC, headers=user).status_code == 403
    assert client.post("/docs/upload", json=DOC, headers=admin).status_code == 400


def test_browser_login_works_and_logout_ends_it(monkeypatch: pytest.MonkeyPatch) -> None:
    client = _client(monkeypatch, user=USER_KEY, admin=ADMIN_KEY)
    assert client.post("/auth/login", json={"key": "wrong"}).status_code == 401

    res = client.post("/auth/login", json={"key": USER_KEY})
    assert res.json() == {"role": "user"}
    cookie = res.headers["set-cookie"]
    assert "HttpOnly" in cookie
    assert "samesite=strict" in cookie.lower()
    assert USER_KEY not in cookie
    assert client.get("/auth/session").json()["role"] == "user"
    assert client.post("/diagnose/stream", json=LOG).status_code == 200
    assert client.post("/docs/reindex").status_code == 403

    assert client.post("/auth/logout").status_code == 204
    assert client.post("/diagnose/stream", json=LOG).status_code == 401


def test_cookie_is_secure_behind_a_tls_proxy(monkeypatch: pytest.MonkeyPatch) -> None:
    client = _client(monkeypatch, admin=ADMIN_KEY)
    headers = {"X-Forwarded-Proto": "https"}
    res = client.post("/auth/login", json={"key": ADMIN_KEY}, headers=headers)
    assert "Secure" in res.headers["set-cookie"]


def test_session_tokens_cannot_be_forged_or_outlive_their_key(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    policy = AccessPolicy.from_keys(USER_KEY, ADMIN_KEY)
    token = policy.issue_session("user")
    assert policy.role_for_session(token) == "user"

    for bad in ("", "x", token.replace("user", "admin", 1), token[:-1], f"{token}é", "user.9.é"):
        assert policy.role_for_session(bad) is None
    assert AccessPolicy.from_keys("rotated", ADMIN_KEY).role_for_session(token) is None
    assert AccessPolicy.from_keys(" ", None).role_for_session(token) is None

    monkeypatch.setattr(auth.time, "time", lambda: 10**11)
    assert policy.role_for_session(token) is None


def test_host_header_cannot_bypass_the_role_check(monkeypatch: pytest.MonkeyPatch) -> None:
    client = _client(monkeypatch, admin=ADMIN_KEY)
    res = client.post("/docs/reindex", headers={"Host": "x/?"})
    assert res.status_code == 401


def test_key_guessing_is_rate_limited_and_odd_keys_do_not_crash(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("RATE_LIMIT_RPM", "3")
    client = _client(monkeypatch, user=USER_KEY, admin=ADMIN_KEY)
    odd = {"X-API-Key": "é".encode("latin-1")}
    codes = [client.get("/docs/list", headers=odd).status_code for _ in range(4)]
    assert codes == [401, 401, 401, 429]
    assert client.post("/auth/login", json={"key": ADMIN_KEY}).status_code == 429
    assert client.cookies.get(SESSION_COOKIE) is None

"""Zero PII/secret leakage unit tests for the deterministic regex redactor."""

from __future__ import annotations

from app.redactor import has_unredacted_secrets, redact_text


def test_redacts_api_keys_jwt_webhook_secret_and_bearer() -> None:
    raw_log = (
        "2026-12-26T09:00:00Z ERROR ERR_API_KEY_REVOKED "
        "Authorization: Bearer acme_live_SuperSecretToken987654321 "
        "signing_secret=whsec_9a8b7c6d5e4f3a2b1c "
        "jwt=eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c "
        "aws=AKIAIOSFODNN7EXAMPLE"
    )

    result = redact_text(raw_log)

    assert result.total_redactions >= 4
    assert "acme_live_SuperSecretToken987654321" not in result.redacted_text
    assert "whsec_9a8b7c6d5e4f3a2b1c" not in result.redacted_text
    assert "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9" not in result.redacted_text
    assert "AKIAIOSFODNN7EXAMPLE" not in result.redacted_text
    # Diagnostic signal must be preserved
    assert "ERR_API_KEY_REVOKED" in result.redacted_text
    assert not has_unredacted_secrets(result.redacted_text)


def test_redacts_pem_private_key_block() -> None:
    raw_log = (
        "IdP config dump:\n"
        "-----BEGIN RSA PRIVATE KEY-----\n"
        "MIIEpAIBAAKCAQEA0Z3VS5JJcds3xfn/ygWyF8PbnGy0AHB7M\n"
        "-----END RSA PRIVATE KEY-----\n"
        "Error: ERR_SAML_CERT_EXPIRED"
    )

    result = redact_text(raw_log)

    assert "MIIEpAIBAAKCAQEA0Z3VS5JJcds3xfn" not in result.redacted_text
    assert "[REDACTED_PRIVATE_KEY]" in result.redacted_text
    assert "ERR_SAML_CERT_EXPIRED" in result.redacted_text
    assert not has_unredacted_secrets(result.redacted_text)


def test_redacts_pii_emails_phones_ssn_and_passwords() -> None:
    raw_log = (
        "Contact jane.doe@enterprise-client.com or +1 415-555-0199 "
        "ssn=123-45-6789 password='MyUltraSecretPassword!' "
        "client_secret=cs_live_1234567890abcdef "
        "code=ERR_WEBHOOK_SIG_INVALID"
    )

    result = redact_text(raw_log)

    for leaked in (
        "jane.doe@enterprise-client.com",
        "415-555-0199",
        "123-45-6789",
        "MyUltraSecretPassword!",
        "cs_live_1234567890abcdef",
    ):
        assert leaked not in result.redacted_text

    assert "[REDACTED_EMAIL]" in result.redacted_text
    assert "[REDACTED_SSN]" in result.redacted_text
    assert "ERR_WEBHOOK_SIG_INVALID" in result.redacted_text
    assert not has_unredacted_secrets(result.redacted_text)


def test_redactor_is_deterministic_and_idempotent() -> None:
    sample = "ERR_CORS_ORIGIN_BLOCKED user=ops@acme.io api_key=sk-1234567890abcdefghij"
    first = redact_text(sample)
    second = redact_text(sample)
    idempotent = redact_text(first.redacted_text)

    assert first.redacted_text == second.redacted_text
    assert first.sha256_redacted == second.sha256_redacted
    assert idempotent.total_redactions == 0
    assert idempotent.redacted_text == first.redacted_text

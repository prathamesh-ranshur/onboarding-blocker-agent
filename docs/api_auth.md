# AcmeCloud API Authentication, Scopes & Rate Limits

## Bearer Token & Tenant Header Requirements

All REST API calls to `https://api.acmecloud.io/v2/` require two mandatory headers:
- `Authorization: Bearer acme_live_<token>` (or `acme_test_<token>` in sandbox)
- `X-Acme-Tenant-ID: <tenant_uuid>`

### Error: `ERR_API_KEY_REVOKED`
Returned with HTTP `401 Unauthorized` when the supplied API key has been manually revoked, expired past its 90-day rotation window, or belongs to a deactivated service account.

**Remediation:**
1. Navigate to AcmeCloud Console -> Settings -> Service Accounts & API Keys.
2. Generate a new scoped API key (do not reuse keys across staging and production).
3. Update your secrets manager (AWS Secrets Manager, Vault, or Kubernetes Secret) and roll the workload pods.
4. Confirm `X-Acme-Tenant-ID` matches the tenant that owns the newly issued key.

**Verification Command:**
```bash
curl -sS -H "Authorization: Bearer $ACME_API_KEY" -H "X-Acme-Tenant-ID: $ACME_TENANT_ID" https://api.acmecloud.io/v2/auth/whoami
```

## OAuth2 Scopes & RBAC Enforcement

### Error: `ERR_INSUFFICIENT_SCOPE_403`
Returned with HTTP `403 Forbidden` when the API key or OAuth2 access token is valid but lacks the required permission scope for the target endpoint (for example, calling `POST /v2/pipelines/sync` requires `pipelines:write`, whereas a default read-only key only grants `pipelines:read`).

**Remediation:**
1. Inspect the `WWW-Authenticate` response header or `required_scope` field in the error JSON.
2. In AcmeCloud Console -> Service Accounts -> Edit Permissions, grant the missing scope (e.g., `pipelines:write`, `billing:read`, or `users:admin`).
3. If using OAuth2 client credentials (`POST /v2/oauth/token`), explicitly request the space-delimited `scope` parameter and mint a fresh access token.

**Verification Command:**
```bash
curl -i -sS -H "Authorization: Bearer $ACME_API_KEY" -H "X-Acme-Tenant-ID: $ACME_TENANT_ID" https://api.acmecloud.io/v2/auth/scopes
```

## JWT Audience & Issuer Validation

### Error: `ERR_JWT_AUDIENCE_MISMATCH`
When authenticating via short-lived OAuth2 JWTs, the `aud` claim must equal `https://api.acmecloud.io/v2` and the `iss` claim must match `https://auth.acmecloud.io/`. Tokens minted for sandbox (`https://api.sandbox.acmecloud.io/v2`) are rejected in production.

## Rate Limiting & Backoff

### Error: `ERR_RATE_LIMIT_429`
Production tenants are allocated 600 requests per minute per API key (burst 100 req/s). Exceeding this returns HTTP `429 Too Many Requests` with a `Retry-After` header in seconds.

**Remediation:**
1. Respect the `Retry-After` header and implement exponential backoff with jitter.
2. Batch bulk reads using `POST /v2/records/batch` (up to 100 IDs per request) instead of per-record polling.

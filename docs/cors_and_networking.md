# AcmeCloud CORS, TLS & Enterprise Networking Guide

## Browser CORS & Preflight Requests

Customer frontend applications embedding the AcmeCloud JS SDK or calling `https://api.acmecloud.io/v2/` from a browser must register every exact origin in the AcmeCloud Tenant Allowlist.

### Error: `ERR_CORS_ORIGIN_BLOCKED`
Browser requests fail with `No 'Access-Control-Allow-Origin' header is present on the requested resource` or `ERR_CORS_ORIGIN_BLOCKED` when the requesting `Origin` header (scheme + host + port) is not explicitly allowlisted. AcmeCloud rejects wildcard `*` origins when `Access-Control-Allow-Credentials: true` is used.

**Remediation:**
1. Open AcmeCloud Console -> Settings -> Security -> Allowed CORS Origins.
2. Add the exact origin including scheme and non-default port (e.g., `https://app.customerdomain.com` or `http://localhost:3000` for local dev), with no trailing slash.
3. Ensure your frontend sends `credentials: "include"` only when cookie sessions are required, and avoid custom non-safelisted headers unless listed in `Access-Control-Allow-Headers`.

**Verification Command:**
```bash
curl -i -X OPTIONS https://api.acmecloud.io/v2/records -H "Origin: https://app.customerdomain.com" -H "Access-Control-Request-Method: POST" -H "Access-Control-Request-Headers: Authorization, X-Acme-Tenant-ID"
```

### Error: `ERR_CORS_PREFLIGHT_405`
Occurs when a customer reverse proxy or API gateway intercepts `OPTIONS` preflight requests and blocks unauthenticated `OPTIONS` calls with HTTP `405 Method Not Allowed` or `401 Unauthorized` before forwarding to AcmeCloud. Configure your proxy to allow unauthenticated `OPTIONS` preflight passthrough.

## TLS Handshake & Corporate Proxy Inspection

### Error: `ERR_TLS_HANDSHAKE_CERT_CHAIN`
AcmeCloud enforces TLS 1.3 (minimum TLS 1.2 with AEAD ciphers) and SNI on all endpoints. `ERR_TLS_HANDSHAKE_CERT_CHAIN` or `unable to verify the first certificate` occurs when a corporate SSL-inspection proxy (e.g., Zscaler, Netskope, Palo Alto) re-signs TLS traffic with an internal root CA not trusted by the customer's Python/Node runtime.

**Remediation:**
1. Export your corporate root CA bundle in PEM format and set `SSL_CERT_FILE=/path/to/corp-ca-bundle.pem` (or `NODE_EXTRA_CA_CERTS`).
2. Alternatively, add `*.acmecloud.io` to your corporate proxy's SSL Bypass / Do-Not-Inspect list.

**Verification Command:**
```bash
openssl s_client -connect api.acmecloud.io:443 -servername api.acmecloud.io -showcerts </dev/null
```

## Firewall Egress & Static NAT IP Allowlisting

### Error: `ERR_NAT_EGRESS_BLOCKED`
Customers running strict egress firewalls or private VPCs must allow outbound TCP `443` to `api.acmecloud.io` and `auth.acmecloud.io`, and allowlist AcmeCloud's static NAT egress IPs (`52.14.88.10/32` and `52.14.88.11/32`) for inbound webhook and connector traffic.

# TLS Certificates, DNS Verification, and mTLS

Troubleshooting guide for B2B onboarding issues involving SSL/TLS handshakes, certificate chains, custom-domain DNS checks, and mutual TLS (mTLS).

## 1. Incomplete Certificate Chain (`UNABLE_TO_VERIFY_LEAF_SIGNATURE`)

**Error signature**

* `SSL certificate problem: unable to get local issuer certificate`

* `unable to verify the first certificate` or `UNABLE_TO_VERIFY_LEAF_SIGNATURE`

* Works in desktop browsers (which cache intermediates) but fails in `curl`, Python, Node.js, or webhook delivery workers.

**Root cause**
The server sends only its leaf certificate and omits the intermediate CA certificate required for strict programmatic TLS validation.

**Fix**

1. Serve the **full chain** file (`fullchain.pem` = leaf certificate + intermediate CA bundle in order) from your reverse proxy, load balancer, or ingress controller.

2. Do not include the self-signed root CA in the served chain—only leaf plus intermediates.

3. Reload the TLS terminator (Nginx, Envoy, ALB, or Cloudflare) and re-test without `-k`/`--insecure`.

**Verification command**

```
openssl s_client -connect api.customer.example.com:443 -servername api.customer.example.com </dev/null 2>/dev/null | grep -E "Verify return code|depth="

```

Expected output ends with `Verify return code: 0 (ok)`.

## 2. Hostname Mismatch or Missing SNI

**Error signature**

* `SSL: certificate subject name does not match target host name`

* `Hostname/IP does not match certificate's altnames`

* `handshake_failure` when connecting to a shared CDN or multi-tenant ingress.

**Root cause**
The client did not send the TLS Server Name Indication (SNI) extension, or the requested subdomain is missing from the certificate's Subject Alternative Name (`SAN`) list.

**Fix**

1. Verify the exact hostname appears in the certificate's SAN extension (note: wildcard `*.example.com` matches `api.example.com` but **not** `a.b.example.com`).

2. Ensure HTTP clients connect using the DNS hostname, not a raw IP address.

3. Confirm SNI is enabled on older proxies, custom TLS sockets, or Java/Python clients.

**Verification command**

```
openssl s_client -connect api.customer.example.com:443 -servername api.customer.example.com </dev/null 2>/dev/null | openssl x509 -noout -ext subjectAltName -dates

```

## 3. Custom Domain DNS Verification Stuck Pending

**Error signature**

* Onboarding portal shows `DNS verification pending` or `TXT record not found` after saving records.

* `NXDOMAIN` or stale old IP returned during webhook or SSO callback checks.

**Root cause**
Common causes include double-appending the root domain in DNS provider forms (for example, `_verify.example.com.example.com`), high TTL caching, or Cloudflare proxy mode (orange cloud) masking a required `CNAME` target.

**Fix**

1. Check how your DNS provider expects hostnames: most require the relative label (`_verify` or `sso`) rather than the FQDN.

2. For `CNAME` ownership checks behind Cloudflare, temporarily set the record to **DNS only** (grey cloud) so the target resolves directly.

3. Lower TTL to `300` seconds before cutover and verify against public resolvers (`1.1.1.1` and `8.8.8.8`) to bypass local/corporate split-horizon DNS caches.

**Verification command**

```
nslookup -type=TXT _verify.customer.example.com 8.8.8.8
nslookup -type=CNAME sso.customer.example.com 1.1.1.1

```

## 4. Mutual TLS (mTLS) Handshake Rejected

**Error signature**

* `alert bad certificate` or `alert certificate required`

* `HTTP/1.1 403 Forbidden` with `client_certificate_invalid` or `unknown_ca`

**Root cause**
The client did not present a certificate, presented an expired certificate, sent a leaf cert whose issuing CA is missing from the server's trust store, or used a cert lacking the `clientAuth` Extended Key Usage (`EKU`).

**Fix**

1. Confirm the client certificate is within its `notBefore`/`notAfter` validity window and matches the paired private key.

2. Verify the certificate includes `TLS Web Client Authentication` in its Extended Key Usage extension.

3. Upload the issuing intermediate and root CA certificates to the server's mTLS trust bundle.

**Verification command**

```
openssl x509 -in client.crt -noout -dates -ext extendedKeyUsage

```

**Escalation criteria**
Escalate to infrastructure security if `Verify return code: 0 (ok)` passes locally but fails only from production egress IPs (indicating a corporate TLS-inspection proxy or firewall rewriting certificates).
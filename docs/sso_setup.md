# AcmeCloud Enterprise SSO Setup Guide (SAML 2.0 & OIDC)

## SAML 2.0 Assertion Consumer Service (ACS) Configuration

AcmeCloud requires exact matching between the Identity Provider (IdP) configured ACS URL and the tenant Service Provider (SP) metadata.

- **Production ACS URL:** `https://auth.acmecloud.io/v2/sso/saml/acs`
- **SP Entity ID:** `urn:acmecloud:sp:prod`
- **NameID Format:** `urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress`

### Error: `ERR_SAML_ACS_MISMATCH`
This error occurs when the `Destination` attribute or `Recipient` inside the `<SubjectConfirmationData>` of the SAMLResponse does not exactly match `https://auth.acmecloud.io/v2/sso/saml/acs`. Common causes include trailing slashes, HTTP instead of HTTPS, or legacy `/v1/sso/acs` URLs copied from sandbox docs.

**Remediation:**
1. Open your IdP application settings (Okta, Microsoft Entra ID, or PingFederate).
2. Update the Single Sign-On URL / Reply URL to `https://auth.acmecloud.io/v2/sso/saml/acs` with no trailing slash.
3. Confirm Audience URI (SP Entity ID) is set to `urn:acmecloud:sp:prod`.
4. Re-export IdP metadata XML and upload it in AcmeCloud Admin Console -> Security -> SSO.

**Verification Command:**
```bash
curl -sS https://auth.acmecloud.io/v2/sso/saml/metadata | grep -i "AssertionConsumerService"
```

## SAML Assertion Clock Skew & Lifetime

AcmeCloud enforces strict SAML assertion validity windows (`NotBefore` and `NotOnOrAfter`) to prevent token replay attacks.

### Error: `ERR_SAML_CLOCK_SKEW`
AcmeCloud allows a maximum clock skew tolerance of 120 seconds between the IdP assertion timestamp and AcmeCloud UTC servers. If the IdP server clock drifts by more than 120 seconds, assertions fail with `ERR_SAML_CLOCK_SKEW`.

**Remediation:**
1. Synchronize the IdP host or ADFS server clock via NTP (`chronyc makestep` or `w32tm /resync`).
2. Ensure the IdP assertion `NotBefore` window is not set more than 120 seconds in the future.
3. Re-test login using an incognito browser window and inspect the SAMLResponse `IssueInstant` against UTC.

**Verification Command:**
```bash
curl -sI https://auth.acmecloud.io/v2/health | grep -i "^date:"
```

## IdP Signing Certificate Rotation

### Error: `ERR_SAML_CERT_EXPIRED`
Triggered when the X.509 signing certificate uploaded to AcmeCloud has expired or no longer matches the active certificate used by the IdP to sign SAML assertions.

**Remediation:**
1. Download the active PEM-encoded X.509 signing certificate from your IdP.
2. In AcmeCloud Admin Console -> Security -> SSO -> Signing Certificates, add the new certificate as Secondary before promoting it to Primary for zero-downtime rotation.
3. Verify the SHA-256 fingerprint matches the IdP metadata XML.

## OIDC Redirect URI Validation

### Error: `ERR_OIDC_REDIRECT_URI`
For OIDC integrations, the IdP must whitelist the exact callback URL `https://auth.acmecloud.io/v2/sso/oidc/callback` and grant the `openid profile email` scopes. Wildcard redirect URIs are rejected by AcmeCloud.

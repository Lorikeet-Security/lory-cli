# PTaaS Web Security Scanning

`lory scan` connects developer workstations directly to Lorikeet Security's **Penetration Testing as a Service (PTaaS)** platform, performing real-time passive and active vulnerability audits against live URLs.

---

## 1. Running a Web Security Scan

To scan any live web application or API:

```bash
# Scan a live domain or staging endpoint
lory scan https://example.com

# Output structured JSON for automation
lory scan https://api.example.com --format=json

# Skip TLS verification for self-signed staging certificates and fail on high+ findings
lory scan https://staging.local --insecure --fail-on=high
```

When an endpoint URL (beginning with `http://` or `https://`, loopback address, or valid hostname/domain) is supplied to `lory scan`, it automatically activates the PTaaS Web Security Scanner instead of local file review (local file and directory paths always take precedence).

### Flags & Options
| Flag | Description | Default |
| :--- | :--- | :--- |
| `--format` | Output format: `table`, `text`, `json`, or `mcp` | `table` |
| `--output-mcp` | Alias for `--format=mcp` | `false` |
| `--insecure` | Skip TLS certificate verification on web scan requests | `false` |
| `--fail-on` | Exit `1` if findings meet or exceed severity (`none`, `info`, `low`, `medium`, `high`, `critical`). Maps `fail` checks to `high` and `warn` checks to `medium`. | `""` |
| `--base-url` | Lorikeet Security platform base URL | `https://lorikeetsecurity.com` |
| `--token` | Lory access token override (or `LORIKEET_TOKEN`) | Stored session |

---

## 2. Platform Audit Protocol

The scan is executed through the Lorikeet Security platform audit API:
```text
POST https://lorikeetsecurity.com/ptaas/tools/scan-api.php
Content-Type: application/json
Authorization: Bearer <Talon_Access_Token>

{
  "url": "https://example.com"
}
```

### Response Payload Structure (`types.WebScanResult`)
```json
{
  "score": 88,
  "target": "https://example.com",
  "scanned_at": "2026-12-03T18:00:00Z",
  "scans_remaining": 19,
  "categories": [
    {
      "name": "HTTP Security Headers",
      "icon": "shield",
      "checks": [
        {
          "name": "Strict-Transport-Security (HSTS)",
          "status": "pass",
          "detail": "max-age=31536000; includeSubDomains; preload configured correctly."
        },
        {
          "name": "Content-Security-Policy (CSP)",
          "status": "pass",
          "detail": "Restricts script-src, object-src, and default-src."
        }
      ]
    },
    {
      "name": "Cookie & Session Security",
      "icon": "lock",
      "checks": [
        {
          "name": "Cookie Security Flags",
          "status": "pass",
          "detail": "All session cookies enforce Secure, HttpOnly, and SameSite=Lax."
        }
      ]
    },
    {
      "name": "Information Leakage",
      "icon": "eye",
      "checks": [
        {
          "name": "Server Version Disclosure",
          "status": "warn",
          "detail": "Server header exposes nginx/1.24.0. Recommend removing banner."
        }
      ]
    }
  ]
}
```
Each check `status` is one of `"pass"`, `"warn"`, `"fail"`, or `"info"`.

---

## 3. Audited Security Controls

The PTaaS engine checks across key web security dimensions:

### 1. HTTP Security Headers
- **Content-Security-Policy (CSP)**: Validates protection against Cross-Site Scripting (XSS) and data injection.
- **Strict-Transport-Security (HSTS)**: Checks for `max-age` (minimum 1 year recommended), `includeSubDomains`, and `preload`.
- **X-Frame-Options / frame-ancestors**: Verifies clickjacking mitigation.
- **X-Content-Type-Options**: Ensures `nosniff` is enforced.
- **Referrer-Policy**: Ensures sensitive path parameters are not leaked in referrers.
- **Permissions-Policy**: Restricts access to sensitive browser APIs (camera, geolocation, microphone).

### 2. Transport Layer Security (TLS/SSL)
- Certificate validity, expiration date, and issuer chain.
- Insecure protocol rejection (TLS 1.0 and TLS 1.1 disabled; TLS 1.2 and TLS 1.3 enforced).
- Strong cipher suite negotiation and Forward Secrecy.

### 3. Cookie & Session Security
- `Secure` flag on all HTTPS cookies.
- `HttpOnly` flag preventing client-side script theft of session identifiers.
- `SameSite` attribute (`Strict` or `Lax`) defending against Cross-Site Request Forgery (CSRF).

### 4. Information Leakage & Fingerprinting
- `Server` and `X-Powered-By` banner suppression.
- Publicly accessible debug, `.git`, `.env`, or configuration files.
- CORS policy review (prevention of wildcard `Access-Control-Allow-Origin: *` with credentials).

---

## 4. Security Scoring & Trust Badge Qualification

The platform computes an overall posture score from **0 to 100**:

| Score Range | Status | Assessment | Trust Badge Eligibility |
| :---: | :---: | :--- | :---: |
| **85 – 100** | **VERIFIED** | Outstanding security controls; passes all high/critical audits. | [PASS] Eligible |
| **70 – 84** | **PASSED** | Acceptable posture; minor low-severity recommendations. | [PASS] Eligible |
| **< 70** | **AUDITED** | Remediation required for key controls before qualification. | [FAIL] Ineligible |

When your application achieves a qualifying score of 70+, `lory` automatically displays a prompt to generate your verified trust badge:

```text
[Lorikeet Trust Badge] Assessment complete (88/100). Run `lory badge example.com` to generate your verified footer badge.
```

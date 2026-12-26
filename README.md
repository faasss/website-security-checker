# Website Security Checker — Headers, TLS and Cookies

Check any website's security posture in seconds. Give it one URL or a hundred, and get back a structured report for each: security headers, TLS certificate expiry, redirect chain, server exposure, cookie flags, a 0–100 score with a letter grade, and concrete fixes you can hand to a developer.

Built for agencies, freelancers and site owners who need to audit client sites in bulk, monitor certificate expiry across a portfolio, or verify a hardening change actually shipped.

## What it checks

- **Security headers** — Strict-Transport-Security, Content-Security-Policy, X-Frame-Options, X-Content-Type-Options, Referrer-Policy, Permissions-Policy. Each is graded `ok` / `warning` / `missing`, including quality checks (HSTS max-age, CSP `unsafe-inline`, Referrer-Policy strength, and more).
- **TLS certificate** — issuer, subject, validity window, days remaining, protocol and cipher. Catch expiring certificates before your visitors do.
- **Redirect chain** — every hop with its status code, so you can see HTTP→HTTPS and domain migrations clearly.
- **Server exposure** — `Server` and `X-Powered-By` headers that leak your stack and versions.
- **Cookie flags** — every cookie set by the response, with Secure / HttpOnly / SameSite checked one by one.
- **Score and fixes** — a weighted 0–100 score (headers 60, TLS 20, cookies 10, exposure 10), an A–F grade, and a plain-language list of exactly what to fix.

This is a passive check: it reads public response headers and the TLS certificate only. No exploitation, no brute force, no port scanning. Private, loopback and link-local addresses are rejected.

## Input

| Field | Type | Default | Description |
| --- | --- | --- | --- |
| `urls` | string[] | — | URLs to check (http or https), up to 100 per run. |
| `timeoutSecs` | integer | 10 | Timeout per request, 1–60 seconds. |
| `maxConcurrency` | integer | 5 | Parallel checks, 1–20. |

Example input:

```json
{
    "urls": ["https://example.com", "https://github.com"],
    "timeoutSecs": 10,
    "maxConcurrency": 5
}
```

## Output

One dataset row per URL:

```json
{
    "url": "https://github.com/",
    "finalUrl": "https://github.com/",
    "ok": true,
    "statusCode": 200,
    "https": true,
    "score": 81,
    "grade": "B",
    "securityHeaders": {
        "Strict-Transport-Security": { "present": true, "value": "max-age=31536000; includeSubdomains; preload", "status": "ok" },
        "Content-Security-Policy": { "present": true, "value": "default-src 'none'; ...", "status": "ok" },
        "Permissions-Policy": { "present": false, "value": null, "status": "missing" }
    },
    "tls": {
        "protocol": "TLSv1.3",
        "issuer": "DigiCert Inc",
        "subject": "github.com",
        "validFrom": "2026-02-05T00:00:00.000Z",
        "validTo": "2027-02-05T23:59:59.000Z",
        "daysRemaining": 212
    },
    "redirectChain": [],
    "serverHeader": "GitHub.com",
    "poweredByHeader": null,
    "cookies": [{ "name": "_gh_sess", "secure": true, "httpOnly": true, "sameSite": "lax" }],
    "recommendations": ["Add a Permissions-Policy that disables browser features the site does not use."],
    "responseTimeMs": 412,
    "checkedAt": "2026-12-26T15:44:46.000Z"
}
```

URLs that fail (timeout, DNS error, connection refused) still produce a row with `ok: false`, an `error` message and an `errorCode`, so bulk runs never lose track of a site. Malformed inputs are reported the same way and are not charged.

## Pricing

Pay per event: **$1.50 per 1,000 results checked** ($0.0015 per URL), plus the standard Actor start event. You only pay for rows where a real check ran — malformed inputs are free. Checking 100 client sites costs about $0.15.

## FAQ

**Does it scan for vulnerabilities?**
No. It performs passive checks on public response headers and the TLS certificate — the same information any browser receives. It does not exploit, brute-force, fuzz or port-scan anything.

**Can I check sites behind a login?**
It checks the public response of the URL you give. Login pages themselves can be checked; authenticated pages will report whatever the server returns to an unauthenticated request (often a redirect to the login page, which shows up in the redirect chain).

**Why is my score low when my site works fine?**
The score measures hardening, not functionality. Most sites ship without several of these headers. The `recommendations` list tells you exactly which ones to add, in plain language.

**How often should I run it?**
After every deploy that touches server config, and on a schedule (weekly is plenty) to watch certificate expiry across all your sites. Apify schedules can run it automatically and send results to a webhook, Google Sheets, or your own API.

**What if a site blocks the checker?**
Some sites challenge automated requests. Those rows come back with the status code and headers the server actually returned, or an error row explaining the failure — never a silent gap.

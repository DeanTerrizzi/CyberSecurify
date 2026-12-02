---
id: http-deep-dive
title: HTTP for Security People
summary: Methods, headers and cookies, the same-origin policy and CORS, and the response headers that harden a site.
minutes: 17
xp: 80
tags: http, web security, same-origin policy, cors, security headers
---

Web applications are the front door of most organisations, and the place where many breaches begin. Before attacking or defending them, you need a precise picture of how browsers and servers talk.

## Requests and responses

- **Methods**: `GET` should only read; `POST`, `PUT`, `PATCH` and `DELETE` change state. State changes over GET are a bug (they can be triggered by an image tag).
- **Headers** carry everything from cookies to content types. Requests can be forged freely by attackers: never trust headers such as `X-Forwarded-For` or `Referer` for security decisions without care.
- **Status codes** tell you what happened; attackers read them too (a 500 after an injected quote is a clue).

Tools such as **Burp Suite** and **OWASP ZAP** sit between your browser and the server so you can inspect and change every request: the web tester's equivalent of a debugger.

## The same-origin policy

Browsers isolate sites by **origin**: scheme + host + port. A page from `https://evil.example` can *send* requests to `https://bank.example`, but it can't *read* the responses. This one rule underpins web security. Most web attacks are ways around it: XSS runs attacker code *inside* the bank's origin; CSRF sends requests without needing to read the answers.

**CORS** (cross-origin resource sharing) lets a server relax the policy deliberately. Misconfigured CORS, such as reflecting any `Origin` while allowing credentials, hands other sites the power to read your users' data.

## Security headers

| Header | Purpose |
|---|---|
| `Strict-Transport-Security` | Always use HTTPS for this site (HSTS) |
| `Content-Security-Policy` | Restrict where scripts, frames and other content may come from; a strong XSS backstop |
| `X-Content-Type-Options: nosniff` | Don't guess content types (stops some injection tricks) |
| `X-Frame-Options` or CSP `frame-ancestors` | Stop the site being framed (clickjacking) |
| `Referrer-Policy` | Limit what leaks in the Referer header |

:::exercise
id: security-headers
title: Audit a response's security headers
--- prompt
Write `missing_headers(headers)` that takes a dict of response headers (names in any case) and returns a sorted list of protections that are missing, using these names: `"hsts"`, `"csp"`, `"nosniff"`, `"framing"`, `"referrer"`. Framing protection counts as present if there's an `X-Frame-Options` header **or** the CSP contains `frame-ancestors`. `nosniff` requires the value `nosniff`.
--- starter
def missing_headers(headers: dict) -> list:
    pass
--- solution
def missing_headers(headers: dict) -> list:
    h = {k.lower(): v for k, v in headers.items()}
    missing = []
    if "strict-transport-security" not in h:
        missing.append("hsts")
    csp = h.get("content-security-policy", "")
    if not csp:
        missing.append("csp")
    if h.get("x-content-type-options", "").strip().lower() != "nosniff":
        missing.append("nosniff")
    if "x-frame-options" not in h and "frame-ancestors" not in csp:
        missing.append("framing")
    if "referrer-policy" not in h:
        missing.append("referrer")
    return sorted(missing)
--- tests
good = {"Strict-Transport-Security": "max-age=63072000", "Content-Security-Policy": "default-src 'self'; frame-ancestors 'none'", "X-Content-Type-Options": "nosniff", "Referrer-Policy": "strict-origin-when-cross-origin"}
assert missing_headers(good) == [], "frame-ancestors in the CSP counts as framing protection"
assert missing_headers({}) == ["csp", "framing", "hsts", "nosniff", "referrer"], "Everything is missing"
assert missing_headers({"x-frame-options": "DENY", "x-content-type-options": "NOSNIFF"}) == ["csp", "hsts", "referrer"], "Header names and the nosniff value are case-insensitive"
assert "nosniff" in missing_headers({"X-Content-Type-Options": "sniff-please"}), "The value must be nosniff"
--- hint
Lower-case the header names first. Framing is satisfied by either X-Frame-Options or a CSP containing frame-ancestors.
:::

:::quiz
Q: Which parts define a web origin?
+ Scheme, host and port
- Host only
- Host and path
- IP address and path
E: https://shop.example:443 and http://shop.example:80 are different origins.

Q: Under the same-origin policy, what can a page on evil.example do with bank.example?
+ Send it requests, but not read the responses
- Read its responses freely
- Neither send nor read
- Read its cookies
E: Sending is allowed (which is why CSRF exists); reading is blocked unless CORS allows it.

Q: Which header is the strongest backstop against cross-site scripting?
+ Content-Security-Policy
- Strict-Transport-Security
- Referrer-Policy
- X-Content-Type-Options
E: A strict CSP can block inline and untrusted scripts even when an injection slips through.
:::

---
id: access-control-and-ssrf
title: Broken Access Control and SSRF
summary: IDOR and missing authorization checks, the most common serious web flaw, and server-side request forgery against cloud metadata.
minutes: 19
xp: 100
tags: access control, idor, bola, ssrf, owasp
---

**Broken access control** sits at number one in the OWASP Top 10:2025, and the 2025 list folded **server-side request forgery** into the same category. Both are about the server doing something for a user that it should never have allowed.

## Insecure direct object references (IDOR)

An API returns `/api/invoices/1041` to its owner. Change the number to `1043`, and if the server only checks that you're logged in, you get someone else's invoice. In API security this is called **BOLA** (broken object-level authorization), and it tops the OWASP API Security Top 10.

:::widget idor-api
:::

Fixes: check ownership or permission **on every request, on the server** (scope the database query to the current user), and test it with automated tests that try other users' IDs. Random, unguessable IDs make enumeration harder but are not a fix on their own: IDs leak in logs, emails and URLs.

Related failures: **missing function-level checks** (any user can call the admin endpoint because the button is merely hidden in the UI), and **mass assignment** (an API copies every field in the request, including `"role": "admin"`).

## Server-side request forgery (SSRF)

Features like link previews, webhooks and "import from URL" make the *server* fetch URLs. If an attacker controls the URL, they can make the server reach places they can't: internal admin panels, databases, and above all **cloud metadata services** at `169.254.169.254`, which can hand out the server's cloud credentials. The 2019 Capital One breach involved exactly this kind of request to the metadata service.

:::widget ssrf
:::

Defences:

- **Allowlist** the destinations the feature needs.
- If you must fetch arbitrary URLs, resolve the hostname, **block private, loopback and link-local addresses**, and re-check after every redirect, using the resolved address for the connection itself (to defeat DNS rebinding).
- Require **IMDSv2** on AWS (session tokens obtained by a PUT request, which simple SSRF can't make) and give servers minimal cloud permissions.

:::exercise
id: fix-ssrf
title: Fix an SSRF allowlist
--- prompt
The avatar fetcher only allows `https://images.example.com`, but checks it with `startswith`, which attackers bypass. Rewrite `is_allowed(url)` to parse the URL and return `True` only if the scheme is exactly `https`, the **hostname** is exactly `images.example.com`, there's no username or password in the URL, and the port is absent or 443.
--- starter
def is_allowed(url: str) -> bool:
    return url.startswith("https://images.example.com")
--- solution
from urllib.parse import urlsplit

def is_allowed(url: str) -> bool:
    try:
        u = urlsplit(url)
        port = u.port
    except ValueError:
        return False
    return u.scheme == "https" and u.hostname == "images.example.com" and u.username is None and u.password is None and port in (None, 443)
--- tests
assert is_allowed("https://images.example.com/cat.png"), "The real CDN is allowed"
assert is_allowed("https://images.example.com:443/a.png"), "An explicit 443 is fine"
assert not is_allowed("https://images.example.com.attacker.example/x"), "A prefix match is not the host"
assert not is_allowed("https://images.example.com@127.0.0.1/admin"), "Userinfo tricks must fail"
assert not is_allowed("http://images.example.com/cat.png"), "Plain HTTP is refused"
assert not is_allowed("https://images.example.com:8443/x"), "Other ports are refused"
assert not is_allowed("https://169.254.169.254/latest/meta-data/"), "Metadata service is refused"
assert not is_allowed("https://images.example.com:99999/x"), "Invalid ports are refused"
--- hint
`urllib.parse.urlsplit` gives you `scheme`, `hostname`, `username`, `password` and `port`. Accessing `.port` raises `ValueError` for an invalid port, so catch it.
:::

:::quiz
Q: A logged-in user reads other users' invoices by changing the ID in the URL. What is the vulnerability?
+ Insecure direct object reference (broken object-level authorization)
- Cross-site scripting
- SQL injection
- Session fixation
E: The server authenticated the user but never checked they were authorised for that object.

Q: Why is the cloud metadata address 169.254.169.254 a prime SSRF target?
+ It can return the server's cloud credentials to whoever the server fetches on behalf of
- It hosts the company website
- It stores password hashes
- It controls DNS
E: Stolen instance credentials let attackers act in the cloud account with the server's permissions.

Q: Which is the strongest SSRF defence for a feature that only needs one image host?
+ An exact allowlist of permitted hosts
- A blocklist of "localhost" and "127.0.0.1"
- Checking the URL starts with the right prefix
- Hiding the feature from the UI
E: Blocklists and prefix checks are bypassable; an exact allowlist isn't.
:::

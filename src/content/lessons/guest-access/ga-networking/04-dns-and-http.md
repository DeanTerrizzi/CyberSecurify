---
id: dns-and-http
title: DNS and HTTP
summary: How names become addresses, how DNS gets attacked and abused, and what an HTTP request really looks like.
minutes: 16
xp: 70
tags: dns, http, web, protocols
---

Two protocols carry most of what users do online: **DNS** turns names into addresses, and **HTTP** carries the web. Both are full of security consequences.

## DNS: the internet's phone book

When you visit `shop.larkspur.example`, your computer asks a **recursive resolver** for the address. If the resolver hasn't cached it, it asks the **root** servers, which point to the servers for `.example`, which point to the domain's **authoritative** name servers, which give the answer. Step through it here:

:::widget dns-resolution
:::

Record types you'll meet constantly:

| Record | Holds |
|---|---|
| **A / AAAA** | IPv4 / IPv6 address |
| **CNAME** | An alias to another name |
| **MX** | Mail servers for the domain |
| **TXT** | Free text, including SPF, DKIM and DMARC email-security policies |
| **NS** | The domain's name servers |
| **PTR** | Reverse lookup: address to name |

DNS shows up in security in three ways:

- **As a target.** Cache poisoning plants a false answer; hijacking a domain's registrar account redirects everything.
- **As a weapon.** Attackers register look-alike domains for phishing, and use domain generation algorithms (DGAs) to make their command servers hard to block.
- **As a tunnel.** DNS queries leave almost every network, so malware can smuggle data out inside long, random-looking subdomains.

And as **evidence**: DNS logs show which hosts tried to reach a bad domain, even when the connection itself was blocked.

## HTTP: requests and responses

An HTTP request is just text (in HTTP/1.1):

```
GET /search?q=turtle HTTP/1.1
Host: shop.larkspur.example
User-Agent: Mozilla/5.0
Cookie: session=4f9c…
```

The server answers with a **status code** and headers:

| Code | Meaning |
|---|---|
| 200 | OK |
| 301 / 302 | Redirect |
| 401 | Not authenticated ("who are you?") |
| 403 | Authenticated but not allowed |
| 404 | Not found |
| 500 | Server error, sometimes a sign an attack payload broke something |

HTTP is **stateless**: each request stands alone. Sessions are faked on top with **cookies**, which is why stealing a session cookie is as good as stealing a password (better, in fact, since it skips MFA). HTTPS wraps all of this in TLS, so only the endpoints can read it.

:::exercise
id: parse-http-request
title: Parse a raw HTTP request
--- prompt
Write `parse_request(raw)` that takes a raw HTTP/1.1 request (lines separated by `\r\n`) and returns a dict with `method`, `path`, `version` and `headers`, where `headers` maps **lower-case** header names to their values. Stop at the blank line that ends the headers.
--- starter
def parse_request(raw: str) -> dict:
    pass
--- solution
def parse_request(raw: str) -> dict:
    head = raw.split("\r\n\r\n", 1)[0]
    lines = head.split("\r\n")
    method, path, version = lines[0].split(" ", 2)
    headers = {}
    for line in lines[1:]:
        if not line:
            break
        name, _, value = line.partition(":")
        headers[name.strip().lower()] = value.strip()
    return {"method": method, "path": path, "version": version, "headers": headers}
--- tests
r = parse_request("GET /search?q=turtle HTTP/1.1\r\nHost: shop.example\r\nUser-Agent: curl/8.0\r\nCookie: session=abc; theme=dark\r\n\r\n")
assert r["method"] == "GET" and r["path"] == "/search?q=turtle" and r["version"] == "HTTP/1.1", "Parse the request line into method, path and version"
assert r["headers"]["host"] == "shop.example", "Header names should be lower-case keys"
assert r["headers"]["cookie"] == "session=abc; theme=dark", "Keep the full header value, including any semicolons"
p = parse_request("POST /login HTTP/1.1\r\nContent-Type: application/x-www-form-urlencoded\r\nX-Note: a: b\r\n\r\nuser=alice&pass=x")
assert p["method"] == "POST", "Handle POST"
assert p["headers"]["x-note"] == "a: b", "Only the first colon separates the name from the value"
assert "user=alice" not in str(p["headers"]), "The body after the blank line is not a header"
--- hint
Split the headers from the body at the first `"\r\n\r\n"`. Then use `str.partition(":")` so values that contain colons stay intact.
:::

:::quiz
Q: Which DNS record type holds a domain's SPF email policy?
- MX
+ TXT
- CNAME
- PTR
E: SPF, DKIM keys and DMARC policies are all published as TXT records.

Q: Why do attackers tunnel data out through DNS?
+ DNS queries are allowed out of almost every network and are rarely inspected closely
- DNS is encrypted by default
- DNS packets are larger than HTTP packets
- DNS servers store files
E: Data hidden in query names travels through resolvers that nearly every network trusts.

Q: An attacker steals a user's session cookie. Why can that be worse than stealing their password?
+ The cookie represents an already-authenticated session, so it can bypass MFA
- Cookies contain the password in plain text
- Cookies never expire
- Cookies are encrypted with the user's key
E: A valid session cookie is proof of a login that already happened, MFA included.
:::

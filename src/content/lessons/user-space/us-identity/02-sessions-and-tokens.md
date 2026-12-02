---
id: sessions-and-tokens
title: Sessions, Cookies and Tokens
summary: How apps remember you after login, cookie security flags, JSON Web Tokens, and how to verify a token without getting fooled.
minutes: 18
xp: 90
tags: sessions, cookies, jwt, authentication
---

HTTP is stateless, so after you log in, the app needs a way to recognise your next request. Whatever carries that recognition (a session ID or a token) becomes as valuable as your password. Often more valuable: it already passed MFA.

## Session cookies

The classic approach: the server creates a random **session ID**, stores your details server-side, and sends the ID back in a cookie. The cookie's flags matter:

| Flag | Protects against |
|---|---|
| `Secure` | Sending the cookie over plain HTTP |
| `HttpOnly` | JavaScript reading the cookie (limits XSS damage) |
| `SameSite=Lax` or `Strict` | Sending the cookie on cross-site requests (CSRF) |
| A short expiry, and server-side invalidation at logout | Long-lived stolen sessions |

Session IDs must be long and random, regenerated at login (or attackers can plant a known ID: **session fixation**), and invalidated on the server when the user logs out.

## JSON Web Tokens

A **JWT** packs claims into the token itself, so the server doesn't need to look anything up. It's three Base64URL parts separated by dots:

```
header.payload.signature
{"alg":"HS256","typ":"JWT"} . {"sub":"alice","role":"user","exp":1900000000} . <signature>
```

The signature (HMAC with a secret, or RSA/ECDSA with a private key) proves the token wasn't changed. Note what JWTs are **not**: encrypted. Anyone holding one can decode the payload, so never put secrets in it.

JWTs have a famous set of pitfalls, and you can try each one in the lab:

- Libraries that trusted the token's own `alg` header, accepting `"alg": "none"` (no signature at all).
- **Weak secrets**: an HS256 token can be cracked offline with a wordlist, then forged at will.
- **Algorithm confusion**: a server expecting RS256 verifying an attacker's HS256 token using the *public* key as the HMAC secret.
- No expiry, or no way to revoke a stolen token before it expires.

:::widget jwt-lab
:::

:::exercise
id: verify-jwt
title: Verify a JWT safely
--- prompt
Write `verify_jwt(token, secret, now)` for HS256 tokens. Return the payload dict if the token is valid, otherwise `None`. Reject a token if: it doesn't have three parts, its header's `alg` isn't exactly `"HS256"` (this blocks `none` and algorithm confusion), the signature doesn't match (compare in constant time), or `exp` is present and `now > exp`.
--- starter
import base64, hashlib, hmac, json

def b64url_decode(s: str) -> bytes:
    return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))

def verify_jwt(token: str, secret: bytes, now: int):
    pass
--- solution
import base64, hashlib, hmac, json

def b64url_decode(s: str) -> bytes:
    return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))

def verify_jwt(token: str, secret: bytes, now: int):
    parts = token.split(".")
    if len(parts) != 3:
        return None
    head, body, sig = parts
    try:
        header = json.loads(b64url_decode(head))
        payload = json.loads(b64url_decode(body))
    except Exception:
        return None
    if header.get("alg") != "HS256":
        return None
    expected = base64.urlsafe_b64encode(hmac.new(secret, f"{head}.{body}".encode(), hashlib.sha256).digest()).rstrip(b"=").decode()
    if not hmac.compare_digest(expected, sig):
        return None
    if "exp" in payload and now > payload["exp"]:
        return None
    return payload
--- tests
import base64, hashlib, hmac, json
def enc(obj):
    return base64.urlsafe_b64encode(json.dumps(obj, separators=(",", ":")).encode()).rstrip(b"=").decode()
def make(header, payload, secret):
    h, p = enc(header), enc(payload)
    s = base64.urlsafe_b64encode(hmac.new(secret, f"{h}.{p}".encode(), hashlib.sha256).digest()).rstrip(b"=").decode()
    return f"{h}.{p}.{s}"
key = b"long-random-server-secret"
good = make({"alg": "HS256", "typ": "JWT"}, {"sub": "alice", "role": "user", "exp": 2000}, key)
assert verify_jwt(good, key, 1000) == {"sub": "alice", "role": "user", "exp": 2000}, "A valid token returns its payload"
assert verify_jwt(good, key, 3000) is None, "Expired tokens are rejected"
assert verify_jwt(good, b"other-secret", 1000) is None, "Wrong key"
h, p, s = good.split(".")
assert verify_jwt(f"{h}.{enc({'sub': 'alice', 'role': 'admin', 'exp': 2000})}.{s}", key, 1000) is None, "A tampered payload must fail"
assert verify_jwt(f"{enc({'alg': 'none', 'typ': 'JWT'})}.{p}.", key, 1000) is None, "alg none must be rejected"
assert verify_jwt(make({"alg": "HS512"}, {"sub": "x"}, key), key, 1000) is None, "Only HS256 is accepted"
assert verify_jwt("not-a-token", key, 1000) is None, "Malformed tokens return None"
--- hint
Pin the algorithm before doing anything else: if `header["alg"] != "HS256"`, stop. Recompute the HMAC over `"header.payload"`, Base64URL-encode it without padding, and compare with `hmac.compare_digest`.
:::

:::quiz
Q: Which cookie flag stops JavaScript (and so most XSS payloads) from reading a session cookie?
+ HttpOnly
- Secure
- SameSite
- Path
E: HttpOnly hides the cookie from document.cookie. XSS can still act as the user, but can't easily steal the session.

Q: Can anyone who holds a JWT read its payload?
+ Yes: it is only Base64URL-encoded and signed, not encrypted
- No: the signature encrypts it
- Only with the secret key
E: Signing protects integrity, not confidentiality. Never put secrets in a JWT payload.

Q: What does regenerating the session ID at login prevent?
+ Session fixation, where an attacker plants a known session ID before the victim logs in
- CSRF
- Brute-force attacks
- Password reuse
E: If the ID stays the same across login, an attacker who set it can ride the authenticated session.
:::

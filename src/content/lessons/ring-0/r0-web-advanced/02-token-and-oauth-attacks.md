---
id: token-and-oauth-attacks
title: Attacking Tokens, OAuth and SAML
summary: JWT algorithm and key attacks, OAuth redirect and code theft, PKCE, consent and device-code phishing, and forged SAML assertions, with a secure code exchange of your own.
minutes: 24
xp: 160
tags: jwt, oauth, pkce, saml, identity attacks, web security
---

Modern authentication is built on tokens: JWTs, OAuth access and refresh tokens, SAML assertions. Steal or forge one and you skip the password, MFA and everything else. This lesson covers the attacks in depth; the User Space identity lessons covered the basics.

## JWT attacks

- **`alg: none`**: libraries that accepted unsigned tokens.
- **Algorithm confusion**: a server expecting RS256 verifies with the *public* key; the attacker sends an HS256 token signed with that public key as the HMAC secret, and a naive library accepts it.
- **Weak HMAC secrets** cracked offline: anyone with one valid token can brute-force the secret with GPU tools, then mint tokens freely.
- **Header injection**: `kid` used in file paths or SQL queries; `jku`/`x5u` pointing the server at attacker-hosted keys.
- **Missing claim checks**: no expiry, audience or issuer validation, so tokens for one service work at another.

Defences: pin the expected algorithm and key per issuer, validate `exp`, `aud` and `iss`, use long random secrets or asymmetric keys, keep access tokens short-lived and rotate refresh tokens.

:::widget jwt-lab
:::

## OAuth attacks

- **Redirect URI manipulation**: lax matching (prefixes, wildcards, open redirects on the client) lets an attacker receive authorisation codes or tokens. The fix is **exact matching** of registered redirect URIs.
- **Code interception and injection**: stolen codes are redeemed by the attacker. **PKCE** binds a code to a secret `code_verifier` that only the legitimate client knows: the client sends `code_challenge = BASE64URL(SHA-256(code_verifier))` at the start and the verifier at the end.
- **Missing `state`**: login CSRF, where the victim ends up signed in to the attacker's account.
- **Consent phishing**: a malicious app asks the user to grant it access to mail or files. No password is stolen, and MFA doesn't help.
- **Device code phishing**: the attacker starts a device sign-in and tricks the victim into entering the code on the real login page, handing over tokens.

The implicit flow is deprecated. Current best practice (RFC 9700, published in 2025, and the OAuth 2.1 draft) is the authorisation code flow with PKCE for every client, exact redirect matching and sender-constrained or short-lived tokens.

## SAML attacks

- **XML signature wrapping**: the signature covers one part of the document while the application reads another.
- **Golden SAML**: with the identity provider's token-signing key, an attacker forges assertions for any user, bypassing MFA. It was used in the SolarWinds intrusions. Protect signing keys like tier-0 assets.

:::exercise
id: oauth-exchange
title: A secure authorisation code exchange
--- prompt
Write `pkce_challenge(verifier)` returning `BASE64URL(SHA-256(verifier))` without `=` padding, and `exchange(codes, code, verifier, redirect_uri, now)` for a token endpoint. `codes` maps code strings to dicts with `challenge`, `redirect_uri`, `expires` and `used`. Return `"ok"` (and mark the code used) only if every check passes, otherwise the **first** failing check's error: `"invalid_code"` (unknown), `"code_reused"` (already used), `"expired"` (`now > expires`), `"redirect_mismatch"` (not an exact match) or `"pkce_failed"`.
--- starter
import base64, hashlib, hmac

def pkce_challenge(verifier: str) -> str:
    pass

def exchange(codes: dict, code: str, verifier: str, redirect_uri: str, now: int) -> str:
    pass
--- solution
import base64, hashlib, hmac

def pkce_challenge(verifier: str) -> str:
    digest = hashlib.sha256(verifier.encode("ascii")).digest()
    return base64.urlsafe_b64encode(digest).decode().rstrip("=")

def exchange(codes: dict, code: str, verifier: str, redirect_uri: str, now: int) -> str:
    entry = codes.get(code)
    if entry is None:
        return "invalid_code"
    if entry["used"]:
        return "code_reused"
    if now > entry["expires"]:
        return "expired"
    if redirect_uri != entry["redirect_uri"]:
        return "redirect_mismatch"
    if not hmac.compare_digest(pkce_challenge(verifier), entry["challenge"]):
        return "pkce_failed"
    entry["used"] = True
    return "ok"
--- tests
v = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"
assert pkce_challenge(v) == "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM", "The RFC 7636 test vector"
codes = {"c1": {"challenge": pkce_challenge(v), "redirect_uri": "https://app.larkspur.example/cb", "expires": 1000, "used": False}}
assert exchange(codes, "nope", v, "https://app.larkspur.example/cb", 900) == "invalid_code"
assert exchange(codes, "c1", v, "https://app.larkspur.example/cb/../evil", 900) == "redirect_mismatch", "Exact matching only"
assert exchange(codes, "c1", "attacker-guess", "https://app.larkspur.example/cb", 900) == "pkce_failed", "A stolen code is useless without the verifier"
assert exchange(codes, "c1", v, "https://app.larkspur.example/cb", 1001) == "expired"
assert exchange(codes, "c1", v, "https://app.larkspur.example/cb", 900) == "ok"
assert exchange(codes, "c1", v, "https://app.larkspur.example/cb", 901) == "code_reused", "Codes are single-use"
--- hint
`base64.urlsafe_b64encode(hashlib.sha256(...).digest())` then strip `=`. Check the conditions in the order listed, and set `used` only on success.
:::

:::quiz
Q: How does PKCE stop a stolen authorisation code from being used?
+ Redeeming it requires the code_verifier, which never left the legitimate client
- It encrypts the code
- It shortens the code's lifetime to zero
- It requires a password
E: The server checks that SHA-256 of the verifier matches the challenge sent earlier.

Q: In a JWT algorithm confusion attack, what does the attacker use as the HMAC secret?
+ The server's RSA public key
- The private key
- An empty string
- The user's password
E: A library that lets the token choose the algorithm verifies HS256 with the public key bytes.

Q: Why doesn't MFA protect against consent phishing?
+ The user grants a malicious app access through the real login, so no password or MFA prompt is bypassed
- MFA is disabled for apps
- The attacker steals the MFA device
- Consent phishing only works on SMS MFA
E: Review and restrict which apps users can consent to.
:::

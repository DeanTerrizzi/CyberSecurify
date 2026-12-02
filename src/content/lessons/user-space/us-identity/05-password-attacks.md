---
id: password-attacks
title: Password Attacks and Defences
summary: Brute force, dictionary attacks, spraying and credential stuffing, offline cracking, and the defences that work against each.
minutes: 17
xp: 90
tags: passwords, credential stuffing, spraying, cracking, hibp
---

Passwords fail in predictable ways. Knowing the attacks tells you which defences matter.

## Online attacks (against a live login)

- **Brute force**: many guesses against one account. Stopped by rate limiting and lockouts.
- **Password spraying**: a few common passwords (`Spring2026!`, `Welcome1`) across *many* accounts, staying under lockout thresholds.
- **Credential stuffing**: replaying username and password pairs leaked from *other* sites, betting on password reuse. Bots spread across many IP addresses look like ordinary logins.

Defences: MFA (ideally phishing-resistant), rate limiting by account *and* by source, bot detection, alerting on many failures across accounts, and **blocking known-breached passwords** at sign-up and change.

## Offline attacks (against stolen hashes)

Once hashes leak, there's no rate limit: attackers crack them at the speed of their GPUs, using wordlists, mangling rules (`password` → `P@ssw0rd2026!`) and masks. Fast unsalted hashes fall in hours; slow salted ones (bcrypt, scrypt, Argon2id) cost attackers orders of magnitude more.

:::widget password-cracking
{"password": "Spring2026!"}
:::

## Checking breached passwords privately

How can a site check whether your new password appears in a breach corpus without sending the password (or even its full hash) anywhere? **k-anonymity**, as used by Have I Been Pwned's Pwned Passwords service:

1. Hash the password with SHA-1 and take the hex digest.
2. Send only the **first 5 characters** to the service.
3. It returns every breached-hash *suffix* that shares that prefix (hundreds of them), with counts.
4. Check locally whether your suffix is in the list.

The service never learns which of the hundreds of hashes, if any, was yours.

:::exercise
id: pwned-check
title: A k-anonymity breached-password check
--- prompt
`range_api(prefix)` simulates the service: given a 5-character upper-case SHA-1 prefix, it returns text lines of `SUFFIX:COUNT` (35-character upper-case suffixes). Write `times_pwned(password, range_api)` that returns how many times the password appears in breaches (0 if not found), sending **only the 5-character prefix** to `range_api`.
--- starter
import hashlib

def times_pwned(password: str, range_api) -> int:
    pass
--- solution
import hashlib

def times_pwned(password: str, range_api) -> int:
    digest = hashlib.sha1(password.encode()).hexdigest().upper()
    prefix, suffix = digest[:5], digest[5:]
    for line in range_api(prefix).splitlines():
        s, _, count = line.partition(":")
        if s.strip() == suffix:
            return int(count)
    return 0
--- tests
import hashlib
BREACHED = {"password": 9_000_000, "Spring2026!": 412, "turtle": 1_337}
sent = []
def fake_api(prefix):
    sent.append(prefix)
    assert len(prefix) == 5, "Only the 5-character prefix may be sent"
    lines = []
    for pw, n in BREACHED.items():
        h = hashlib.sha1(pw.encode()).hexdigest().upper()
        if h.startswith(prefix):
            lines.append(f"{h[5:]}:{n}")
    lines.append("0000000000000000000000000000000000A:3")
    return "\r\n".join(lines)
assert times_pwned("password", fake_api) == 9_000_000, "A very common password"
assert times_pwned("Spring2026!", fake_api) == 412, "A seasonal password"
assert times_pwned("vK9#qT2!mZ7@wL4x", fake_api) == 0, "A random password isn't in the corpus"
assert all(len(p) == 5 for p in sent), "Never send more than the prefix"
--- hint
Upper-case the SHA-1 hex digest, split it into the first 5 characters and the remaining 35, call the API with the prefix only, and look for your suffix in the returned lines.
:::

:::quiz
Q: Thousands of logins arrive from many IP addresses, each trying a different username and password pair, mostly failing. What is this most likely to be?
- Password spraying
+ Credential stuffing with leaked username and password pairs
- Brute force against one account
- A denial-of-service attack
E: Stuffing replays pairs leaked elsewhere, across many accounts, often from distributed bots.

Q: Why does rate limiting not help once password hashes have been stolen?
+ Offline cracking never touches the login system
- Rate limits don't apply to hashes
- Hashes are encrypted
E: Offline, the only brake is how expensive each guess is, which is why slow salted hashes matter.

Q: In the k-anonymity check, how many characters of the SHA-1 hash are sent to the service?
= 5
E: Only the first five hex characters, matching hundreds of hashes, so the service can't tell which one is yours.
:::

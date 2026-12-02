---
id: authentication-and-mfa
title: Authentication and MFA
summary: The factors of authentication, why some MFA is phishable and some isn't, passkeys, and how authenticator codes really work.
minutes: 18
xp: 90
tags: identity, mfa, totp, passkeys, fido2
---

Identity is the new perimeter. With cloud apps and remote work, the thing standing between an attacker and your company's data is usually a login page. Most breaches involve stolen or abused credentials somewhere along the way.

## Factors

Authentication combines **factors** of different kinds:

- **Something you know**: a password or PIN.
- **Something you have**: a phone, a security key, a smart card.
- **Something you are**: a fingerprint or face.

**Multi-factor authentication (MFA)** requires at least two *different kinds*. Two passwords is still one factor.

## Not all MFA is equal

| Method | Phishable? | Notes |
|---|---|---|
| SMS codes | Yes | Also vulnerable to SIM swapping |
| Authenticator app codes (TOTP) | Yes | A proxy phishing page can relay the code in real time |
| Push approval | Yes | MFA fatigue: attackers spam prompts until someone approves. **Number matching** helps |
| **FIDO2 security keys / passkeys** | **No** | The browser binds the signature to the real site's domain, so a look-alike site gets nothing usable |

Passkeys replace passwords entirely with a key pair: the private key stays on your device (often synced by your platform's password manager), and the site stores only the public key. There's no shared secret to phish, reuse or leak in a breach. US government guidance and a growing list of big platforms push **phishing-resistant MFA** for exactly these reasons.

:::callout example MFA fatigue in the wild
In the 2022 Uber breach, the attacker bombarded a contractor with push requests, then contacted them claiming to be IT support and asking them to accept one. They did. Number matching (typing a number shown on the login screen) and phishing-resistant methods stop this.
:::

## How authenticator codes work

The six-digit codes from authenticator apps are **TOTP** (time-based one-time passwords, RFC 6238). When you enrol, the site and your app share a secret (usually shown as a QR code). Every 30 seconds both compute:

1. $T = \lfloor \text{unix time} / 30 \rfloor$, the number of 30-second steps since 1970.
2. $\text{HMAC-SHA1}(\text{secret}, T)$, with $T$ as an 8-byte big-endian number.
3. **Dynamic truncation**: take the low 4 bits of the last byte as an offset, read 4 bytes from there, drop the top bit, and keep the last 6 (or 8) decimal digits.

Because both sides share the secret, the code proves you hold it. That's also the weakness: whoever steals the secret (or relays a code within its 30 seconds) can log in.

:::exercise
id: totp
title: Implement TOTP (RFC 6238)
--- prompt
Write `totp(secret, unix_time, digits=6, step=30)` where `secret` is the raw shared key as `bytes`. Return the code as a zero-padded string. Use HMAC-SHA1 and the dynamic truncation described above.
--- starter
import hmac, hashlib, struct

def totp(secret: bytes, unix_time: int, digits: int = 6, step: int = 30) -> str:
    pass
--- solution
import hmac, hashlib, struct

def totp(secret: bytes, unix_time: int, digits: int = 6, step: int = 30) -> str:
    counter = struct.pack(">Q", unix_time // step)
    mac = hmac.new(secret, counter, hashlib.sha1).digest()
    offset = mac[-1] & 0x0F
    code = struct.unpack(">I", mac[offset:offset + 4])[0] & 0x7FFFFFFF
    return str(code % 10 ** digits).zfill(digits)
--- tests
key = b"12345678901234567890"
# Test vectors from RFC 6238, Appendix B (SHA-1, 8 digits)
for t, want in [(59, "94287082"), (1111111109, "07081804"), (1111111111, "14050471"), (1234567890, "89005924"), (2000000000, "69279037")]:
    assert totp(key, t, digits=8) == want, f"RFC 6238 vector failed at T={t}"
assert totp(key, 59) == "287082", "With 6 digits, keep the last six"
assert totp(key, 59) == totp(key, 31), "Times in the same 30-second window give the same code"
assert totp(key, 59) != totp(key, 61), "The next window gives a new code"
--- hint
`struct.pack(">Q", n)` packs the counter as 8 big-endian bytes. After HMAC, `offset = mac[-1] & 0x0F`, then read four bytes with `struct.unpack(">I", ...)` and mask off the top bit with `& 0x7FFFFFFF`.
:::

:::quiz
Q: A login asks for a password and then a security question. Is that MFA?
- Yes
+ No: both are "something you know"
E: MFA needs factors of different kinds.

Q: Why can't a look-alike phishing site use a FIDO2 or passkey login?
+ The signature is bound to the real site's domain, so it's useless on another domain
- Passkeys are longer than passwords
- Phishing sites can't use HTTPS
- Passkeys expire every 30 seconds
E: The browser includes the origin in what the authenticator signs. A different origin gets a different, useless result.

Q: Which mitigation most directly targets MFA fatigue (push bombing)?
+ Number matching on push approvals
- Longer passwords
- SMS codes instead of push
- Shorter session timeouts
E: Number matching forces the user to type a code shown on the real login screen, so blind approvals stop working.
:::

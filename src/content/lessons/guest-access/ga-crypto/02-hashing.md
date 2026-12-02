---
id: hashing
title: Hash Functions
summary: What makes a hash function secure, the avalanche effect, why MD5 and SHA-1 are broken, and how HMAC adds a key.
minutes: 16
xp: 80
tags: cryptography, hashing, sha-256, hmac, integrity
---

A **cryptographic hash function** turns any input (a password, a file, a whole disk image) into a fixed-size fingerprint. SHA-256 always produces 256 bits, written as 64 hex characters, whether you hash one byte or a terabyte.

## What "secure" means for a hash

1. **Preimage resistance**: given a hash, you can't find an input that produces it. It's one-way.
2. **Second-preimage resistance**: given one input, you can't find a *different* input with the same hash.
3. **Collision resistance**: you can't find *any* two inputs with the same hash.

Plus the **avalanche effect**: change one bit of input and about half the output bits flip, with no visible pattern.

:::widget hash-avalanche
:::

## Broken hashes

- **MD5** (128-bit): practical collisions since 2004. Attackers have used MD5 collisions to forge certificates, most famously the Flame malware's fake Microsoft code-signing certificate in 2012.
- **SHA-1** (160-bit): Google and CWI Amsterdam published the first practical collision (two different PDFs, same SHA-1) in 2017.
- **SHA-2** (SHA-256, SHA-512) and **SHA-3** are the safe choices today.

MD5 is still fine for spotting accidental corruption or as a lookup key in malware databases. It must never be trusted where an attacker could choose the input.

## Why collisions come sooner than you'd think

The **birthday paradox**: in a room of just 23 people, there's a better-than-even chance two share a birthday. For an $n$-bit hash, collisions are expected after about $2^{n/2}$ attempts, not $2^n$. So a 128-bit hash offers only about 64 bits of collision resistance, which is one reason modern systems use 256-bit hashes.

## Where hashes are used

- **Integrity**: software downloads publish their SHA-256 so you can check the file wasn't altered.
- **Forensics**: responders hash disk images to prove evidence is unchanged.
- **Threat intelligence**: malware samples are identified by their hashes.
- **Password storage**: with important caveats, covered in the next lessons.

## Adding a key: HMAC

A plain hash proves nothing about *who* made it: an attacker who changes a message can just recompute the hash. An **HMAC** mixes a secret key into the hash, so only someone with the key can produce a valid tag. APIs sign requests this way, and so do the JWTs you'll attack later.

:::exercise
id: hmac-verify
title: Sign and verify messages with HMAC
--- prompt
Write `sign(key, message)` returning the HMAC-SHA256 of `message` (both `bytes`) as a hex string, and `verify(key, message, tag)` returning whether the tag is valid. Use a **constant-time** comparison in `verify`, so response timing can't leak how much of a forged tag was right.
--- starter
import hmac, hashlib

def sign(key: bytes, message: bytes) -> str:
    pass

def verify(key: bytes, message: bytes, tag: str) -> bool:
    pass
--- solution
import hmac, hashlib

def sign(key: bytes, message: bytes) -> str:
    return hmac.new(key, message, hashlib.sha256).hexdigest()

def verify(key: bytes, message: bytes, tag: str) -> bool:
    return hmac.compare_digest(sign(key, message), tag)
--- tests
k = b"Jefe"
assert sign(k, b"what do ya want for nothing?") == "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843", "Matches the RFC 4231 test vector"
t = sign(b"server-key", b"amount=100&to=alice")
assert verify(b"server-key", b"amount=100&to=alice", t), "A valid tag verifies"
assert not verify(b"server-key", b"amount=900&to=alice", t), "A changed message must fail"
assert not verify(b"wrong-key", b"amount=100&to=alice", t), "The wrong key must fail"
assert not verify(b"server-key", b"amount=100&to=alice", "0" * 64), "A forged tag must fail"
--- hint
`hmac.new(key, message, hashlib.sha256).hexdigest()` signs; `hmac.compare_digest(a, b)` compares in constant time.
:::

:::quiz
Q: How many hex characters is a SHA-256 hash?
= 64
E: 256 bits ÷ 4 bits per hex digit = 64.

Q: Roughly how many hashes must an attacker compute to find a collision in an n-bit hash?
- 2^n
+ 2^(n/2)
- n^2
- 2n
E: The birthday bound: collisions arrive near the square root of the output space.

Q: Why isn't a plain SHA-256 enough to stop an attacker tampering with an API request?
+ The attacker can modify the request and recompute the hash; there's no secret involved
- SHA-256 is broken
- Hashes can't be sent over HTTP
- SHA-256 is too slow
E: Integrity against an attacker needs a key: an HMAC or a digital signature.
:::

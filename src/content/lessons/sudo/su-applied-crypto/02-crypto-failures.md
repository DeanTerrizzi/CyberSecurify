---
id: crypto-failures
title: When Cryptography Fails
summary: Padding oracles, nonce and keystream reuse, length extension, bad randomness and protocol downgrades: the real-world failures behind OWASP's Cryptographic Failures, and a keystream-reuse attack of your own.
minutes: 20
xp: 130
tags: cryptography, padding oracle, nonce reuse, side channels, attacks
---

Cryptographic Failures sits at A04 in the OWASP Top 10:2025. The failures below have each broken real systems, and each comes from violating one of the rules in the previous lesson.

## Padding oracles

CBC mode pads plaintext to whole blocks. If a server reveals whether the padding of a submitted ciphertext was valid (a different error message, status code or even response time), an attacker can decrypt data byte by byte without the key, by tweaking the previous block and watching the responses. This broke ASP.NET in 2010, and the POODLE (2014) and Lucky Thirteen (2013) attacks used related ideas against SSL and TLS. The fix is authenticated encryption, checked before anything else.

:::widget padding-oracle
:::

## Nonce and keystream reuse

Stream ciphers and counter modes (CTR, GCM) XOR the plaintext with a **keystream** derived from the key and nonce. Reuse the same key and nonce for two messages, and the keystream cancels out: c1 ⊕ c2 = p1 ⊕ p2. If the attacker knows or guesses one plaintext, they get the other for free. WEP Wi-Fi encryption fell partly this way, and with GCM, nonce reuse also exposes the authentication key, so forgeries become possible.

## Other classics

- **Length extension**: hashes like SHA-256 and MD5 let an attacker compute `H(secret ‖ message ‖ extra)` from `H(secret ‖ message)` without knowing the secret. Home-made MACs built that way are forgeable; HMAC isn't.
- **Bad randomness**: a 2006 code change in Debian's OpenSSL package (found in 2008) left only about 32,768 possible keys per key type. Sony's PlayStation 3 signed code with ECDSA using the **same nonce** every time, which revealed its private signing key in 2010.
- **Timing side channels**: comparing a MAC byte by byte with `==` leaks how many bytes matched.
- **Algorithm confusion**: JSON Web Token libraries that accepted `alg: none`, or verified an HMAC token using an RSA public key as the secret.
- **Downgrades and legacy**: SSL 3.0, TLS 1.0/1.1, RC4, and SHA-1 certificates (a practical SHA-1 collision was published in 2017) linger in old systems long after they're broken.
- **Hard-coded keys**: one key shared by every installed device, extractable from any of them.

:::exercise
id: keystream-reuse
title: Exploit keystream reuse
--- prompt
A service encrypts every message with AES-CTR using the **same key and nonce**. You captured two ciphertexts and know the first plaintext (a standard header). Write `recover(c1, c2, known_p1)` that returns as much of the second plaintext as the known plaintext allows: `p2[i] = c1[i] ^ c2[i] ^ p1[i]` for each position covered by all three.
--- starter
def recover(c1: bytes, c2: bytes, known_p1: bytes) -> bytes:
    pass
--- solution
def recover(c1: bytes, c2: bytes, known_p1: bytes) -> bytes:
    return bytes(a ^ b ^ p for a, b, p in zip(c1, c2, known_p1))
--- tests
import os
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
key, nonce = os.urandom(32), os.urandom(16)
def ctr(data):
    enc = Cipher(algorithms.AES(key), modes.CTR(nonce)).encryptor()
    return enc.update(data) + enc.finalize()
p1 = b"STATUS REPORT 2026-12-01: all systems nominal."
p2 = b"WIRE 250000 USD TO ACCOUNT 7712-0045 BY FRIDAY"
c1, c2 = ctr(p1), ctr(p2)
assert c1 != p1 and c2 != p2, "The messages really are encrypted"
assert recover(c1, c2, p1) == p2, "Reusing the keystream reveals the second message"
assert recover(c1, c2, p1[:14]) == p2[:14], "A partial known plaintext reveals a partial message"
--- hint
`zip` the three byte strings together (it stops at the shortest) and XOR the bytes at each position.
:::

:::quiz
Q: What does a padding oracle attack need from the server?
+ Any observable difference between valid and invalid padding (an error message, status code or timing)
- The encryption key
- Physical access to the server
- A quantum computer
E: One bit of information per query is enough to decrypt everything, eventually.

Q: Two messages were encrypted with AES-CTR using the same key and nonce. What does XORing the ciphertexts give?
+ The XOR of the two plaintexts
- The key
- Random noise
- The nonce
E: The identical keystreams cancel out.

Q: Why is H(secret || message) with SHA-256 a broken MAC?
+ Length extension lets attackers forge tags for extended messages without the secret
- SHA-256 is reversible
- It's too slow
- It produces collisions easily
E: Use HMAC, which is designed for this.
:::

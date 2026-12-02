---
id: symmetric-and-public-key
title: Symmetric and Public-Key Cryptography
summary: AES and authenticated encryption, the key-distribution problem, Diffie–Hellman, RSA and signatures, and how they combine.
minutes: 18
xp: 90
tags: cryptography, aes, rsa, diffie-hellman, signatures
---

Modern cryptography gives you two families of tools. Real systems almost always use both.

## Symmetric encryption

**Symmetric** ciphers use the same secret key to encrypt and decrypt. They are fast enough to encrypt everything: disks, network traffic, databases.

- **AES** is the standard block cipher: 128-bit blocks, with 128-, 192- or 256-bit keys.
- **ChaCha20** is a fast stream cipher, popular on phones without AES hardware.

A block cipher needs a **mode** to encrypt more than one block. **ECB** encrypts each block independently and leaks patterns; you'll see why in the Applied Cryptography module. Today's default is an **AEAD** mode (authenticated encryption with associated data), such as **AES-GCM** or **ChaCha20-Poly1305**. They encrypt *and* attach a tag, so any tampering is detected. The one rule you must never break: **never reuse a nonce with the same key.**

## The key-distribution problem

Symmetric crypto has a chicken-and-egg problem: how do two parties who have never met agree on a secret key over a network anyone can watch?

## Public-key cryptography

**Asymmetric** (public-key) cryptography gives each party a key pair: a **public key** anyone may have, and a **private key** only they hold.

- **Diffie–Hellman (DH)** lets two parties agree on a shared secret over a public channel; eavesdroppers see the public values but can't compute the secret. Modern systems use the elliptic-curve version (such as X25519).
- **RSA** can encrypt to someone's public key and sign with a private key. Its security rests on how hard it is to factor a huge number.
- **Digital signatures** (RSA, ECDSA, Ed25519): sign with your private key; anyone verifies with your public key. That gives integrity, authenticity and non-repudiation.

:::widget diffie-hellman
:::

Diffie–Hellman alone doesn't prove *who* is on the other end: a man in the middle can run DH with both sides. Signatures and certificates close that gap.

## Hybrid encryption: how TLS and messaging work

Public-key operations are slow and suit small data, so real protocols combine them: **public-key crypto** authenticates the parties and agrees a fresh key, then **symmetric crypto** encrypts the data with it. TLS, SSH, Signal and VPNs all follow this pattern.

:::exercise
id: aes-gcm-seal
title: Authenticated encryption with AES-GCM
--- prompt
Using the `cryptography` library, write `seal(key, plaintext, aad)` that encrypts with AES-GCM using a **fresh random 12-byte nonce** and returns `nonce + ciphertext`, and `open_sealed(key, blob, aad)` that splits off the nonce and decrypts. Decryption must fail (raise an exception) if anything was tampered with, including the associated data `aad`.
--- starter
import os
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

def seal(key: bytes, plaintext: bytes, aad: bytes) -> bytes:
    pass

def open_sealed(key: bytes, blob: bytes, aad: bytes) -> bytes:
    pass
--- solution
import os
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

def seal(key: bytes, plaintext: bytes, aad: bytes) -> bytes:
    nonce = os.urandom(12)
    return nonce + AESGCM(key).encrypt(nonce, plaintext, aad)

def open_sealed(key: bytes, blob: bytes, aad: bytes) -> bytes:
    return AESGCM(key).decrypt(blob[:12], blob[12:], aad)
--- tests
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
key = AESGCM.generate_key(bit_length=256)
blob = seal(key, b"wire $5,000 to account 42", b"invoice-17")
assert isinstance(blob, bytes) and len(blob) == 12 + len(b"wire $5,000 to account 42") + 16, "Return nonce (12) + ciphertext + 16-byte tag"
assert open_sealed(key, blob, b"invoice-17") == b"wire $5,000 to account 42", "Round trip should return the plaintext"
assert seal(key, b"same", b"") != seal(key, b"same", b""), "Each call must use a fresh nonce"
tampered = bytearray(blob); tampered[20] ^= 1
for bad, aad in ((bytes(tampered), b"invoice-17"), (blob, b"invoice-18")):
    try:
        open_sealed(key, bad, aad)
        raise AssertionError("Tampering must be detected")
    except AssertionError:
        raise
    except Exception:
        pass
--- hint
`AESGCM(key).encrypt(nonce, plaintext, aad)` returns ciphertext with the tag appended. Prepend the nonce so the receiver can find it; it doesn't need to be secret, only unique.
:::

:::quiz
Q: What does an AEAD mode like AES-GCM add on top of encryption?
+ Integrity: a tag that detects any tampering
- Compression
- A second key
- Public-key encryption
E: Authenticated encryption guarantees confidentiality and integrity together.

Q: Why doesn't plain Diffie–Hellman stop a man-in-the-middle attack?
+ It doesn't authenticate who you are exchanging keys with
- Its math can be reversed
- It uses symmetric keys
- It only works on local networks
E: An attacker can run separate exchanges with each side. Signatures and certificates prove identities.

Q: In hybrid encryption, what does the public-key part usually do?
+ Authenticate the parties and agree on a symmetric key
- Encrypt all the data
- Compress the data
- Replace the need for keys
E: Public-key operations set things up; fast symmetric ciphers protect the bulk data.
:::

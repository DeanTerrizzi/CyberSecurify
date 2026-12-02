---
id: using-crypto-correctly
title: Using Cryptography Correctly
summary: The rules engineers actually need: misuse-resistant libraries, authenticated encryption, nonces, randomness, password hashing, and key management with envelope encryption.
minutes: 19
xp: 120
tags: cryptography, aead, key management, kms, envelope encryption
---

Cryptographic algorithms are rarely what breaks. What breaks is how they're used: the wrong mode, a reused nonce, a predictable key, a key sitting next to the data it protects. This lesson is the engineer's rulebook.

## The rules

1. **Don't design your own algorithms or protocols.** Use well-reviewed ones, through **high-level, misuse-resistant libraries** (libsodium, Google Tink, the recipes layer of Python's `cryptography`).
2. **Encrypt with authenticated encryption (AEAD)**: AES-GCM or ChaCha20-Poly1305. They protect integrity as well as confidentiality; unauthenticated modes let attackers flip bits or run padding-oracle attacks.
3. **Never use ECB mode**: identical plaintext blocks give identical ciphertext blocks, so patterns survive encryption (see the lab).
4. **Never reuse a nonce with the same key.** With GCM, a repeated nonce leaks plaintext relationships *and* the authentication key.
5. **Use a cryptographically secure random generator** (`secrets` or `os.urandom` in Python), never `random`.
6. **Hash passwords with a slow, salted password hash**: Argon2id, scrypt or bcrypt. Never plain SHA-256.
7. **Use HMAC for message authentication** and compare MACs in **constant time** (`hmac.compare_digest`).
8. **Use TLS for data in transit**, and never switch off certificate verification "just for testing" (it ends up in production).

:::widget ecb-penguin
:::

## Key management is the hard part

Encryption turns a big secret (the data) into a small one (the key). Where the key lives decides everything.

- Keep keys in a **key management service (KMS)** or **hardware security module (HSM)**, not in code, config files or the database they protect.
- **Envelope encryption**: each record or file gets its own random **data key**; the data key is encrypted ("wrapped") by a **key-encryption key** that never leaves the KMS. You store the wrapped data key next to the ciphertext.
- **Rotation** becomes cheap: re-wrap the small data keys under a new key-encryption key, without re-encrypting terabytes of data.
- **Access to keys is access to data**: log and restrict who can call decrypt, and separate those duties from database administration.

:::exercise
id: envelope-encryption
title: Envelope encryption with key rotation
--- prompt
Using `AESGCM` and RFC 3394 key wrapping (`aes_key_wrap`/`aes_key_unwrap`), write:

- `encrypt_record(kek, plaintext, aad)`: generate a fresh 256-bit data key and a random 12-byte nonce, encrypt with AES-GCM, wrap the data key with `kek`, and return `{"wrapped": ..., "nonce": ..., "ct": ...}`.
- `decrypt_record(kek, record, aad)`: unwrap the data key and decrypt.
- `rotate(old_kek, new_kek, record)`: return a new record whose data key is re-wrapped under `new_kek`, with the **same** nonce and ciphertext.
--- starter
import os
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.keywrap import aes_key_wrap, aes_key_unwrap

def encrypt_record(kek: bytes, plaintext: bytes, aad: bytes) -> dict:
    pass

def decrypt_record(kek: bytes, record: dict, aad: bytes) -> bytes:
    pass

def rotate(old_kek: bytes, new_kek: bytes, record: dict) -> dict:
    pass
--- solution
import os
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.keywrap import aes_key_wrap, aes_key_unwrap

def encrypt_record(kek: bytes, plaintext: bytes, aad: bytes) -> dict:
    data_key = AESGCM.generate_key(bit_length=256)
    nonce = os.urandom(12)
    ct = AESGCM(data_key).encrypt(nonce, plaintext, aad)
    return {"wrapped": aes_key_wrap(kek, data_key), "nonce": nonce, "ct": ct}

def decrypt_record(kek: bytes, record: dict, aad: bytes) -> bytes:
    data_key = aes_key_unwrap(kek, record["wrapped"])
    return AESGCM(data_key).decrypt(record["nonce"], record["ct"], aad)

def rotate(old_kek: bytes, new_kek: bytes, record: dict) -> dict:
    data_key = aes_key_unwrap(old_kek, record["wrapped"])
    return {"wrapped": aes_key_wrap(new_kek, data_key), "nonce": record["nonce"], "ct": record["ct"]}
--- tests
import os
kek1, kek2 = os.urandom(32), os.urandom(32)
r1 = encrypt_record(kek1, b"patient 4471: allergy to penicillin", b"record-4471")
r2 = encrypt_record(kek1, b"patient 4471: allergy to penicillin", b"record-4471")
assert r1["wrapped"] != r2["wrapped"] and r1["ct"] != r2["ct"], "Every record gets its own data key"
assert decrypt_record(kek1, r1, b"record-4471") == b"patient 4471: allergy to penicillin", "Round trip"
r1b = rotate(kek1, kek2, r1)
assert r1b["ct"] == r1["ct"] and r1b["nonce"] == r1["nonce"], "Rotation doesn't re-encrypt the data"
assert decrypt_record(kek2, r1b, b"record-4471") == b"patient 4471: allergy to penicillin", "The new key works"
for bad in ((kek1, r1b, b"record-4471"), (kek2, r1b, b"record-9999")):
    try:
        decrypt_record(*bad)
    except Exception:
        continue
    raise AssertionError("The old key and the wrong associated data must both fail")
--- hint
`AESGCM.generate_key(bit_length=256)` makes the data key. `aes_key_wrap(kek, data_key)` wraps it and `aes_key_unwrap(kek, wrapped)` unwraps it (raising an exception for the wrong key). Rotation only touches the wrapped key.
:::

:::quiz
Q: Why does the encrypted penguin image still show the penguin in ECB mode?
+ Identical plaintext blocks encrypt to identical ciphertext blocks, so patterns survive
- AES is broken
- The key was too short
- The image wasn't encrypted
E: ECB has no chaining or nonce, so repetition shows through.

Q: What is the main advantage of envelope encryption for key rotation?
+ Only the small wrapped data keys need re-encrypting, not all the data
- It makes encryption faster
- It removes the need for a KMS
- It allows ECB mode
E: Rotate the key-encryption key by re-wrapping data keys.

Q: Which function should generate an API secret in Python?
+ secrets.token_urlsafe()
- random.random()
- hash(time.time())
- uuid.uuid1()
E: The secrets module uses the operating system's cryptographically secure generator.
:::

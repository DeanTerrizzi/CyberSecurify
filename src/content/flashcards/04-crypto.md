---
id: crypto
title: Cryptography Essentials
description: Primitives, modes, properties and the mistakes that break them.
icon: KeyRound
---

Q: Hashing vs encryption vs encoding
A: Hashing is one-way; encryption is reversible with a key; encoding (Base64, hex) is reversible by anyone.

Q: AEAD
A: **Authenticated encryption with associated data**: confidentiality plus integrity in one primitive (AES-GCM, ChaCha20-Poly1305). Tampered ciphertext fails to decrypt.

Q: Why never ECB mode?
A: Identical plaintext blocks give identical ciphertext blocks, so patterns leak (the ECB penguin).

Q: Nonce
A: A "number used once" per key. Reusing one with AES-GCM or any stream cipher is catastrophic.

Q: Salt
A: A unique random value per password, hashed with it, so identical passwords hash differently and precomputed tables fail.

Q: Password hashing functions
A: Deliberately slow, memory-hard functions: **Argon2id**, scrypt, bcrypt (PBKDF2 where required). Never plain SHA-256.

Q: HMAC
A: A keyed MAC built from a hash, safe against length-extension attacks. Compare tags in constant time.

Q: Three properties of a cryptographic hash
A: **Preimage** resistance (can't invert), **second-preimage** resistance (can't find another input with the same hash) and **collision** resistance (can't find any two inputs that collide).

Q: Birthday bound
A: Collisions in an n-bit hash appear after about $2^{n/2}$ inputs.

Q: Digital signature
A: Created with a private key, verified with the public key: proves origin and integrity (RSA-PSS, ECDSA, Ed25519, ML-DSA).

Q: Forward secrecy
A: Ephemeral key exchange per session, so stealing a long-term key later can't decrypt recorded traffic.

Q: Diffie-Hellman
A: Two parties agree a shared secret over a public channel; authenticate it (with signatures) or it's open to man-in-the-middle attacks.

Q: Kerckhoffs's principle
A: A system should stay secure even if everything except the key is public.

Q: ML-KEM and ML-DSA
A: NIST's 2024 post-quantum standards for key establishment (FIPS 203) and signatures (FIPS 204), based on module lattices.

Q: Harvest now, decrypt later
A: Recording encrypted traffic today to decrypt once a large quantum computer exists, why key exchange is migrating to post-quantum first.

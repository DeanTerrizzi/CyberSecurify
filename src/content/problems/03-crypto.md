---
topic: crypto
---

:::problem
id: cry-ecc-strength
title: Security level of a 256-bit curve
difficulty: 2
tags: ecc, key sizes
answer: 128
--- prompt
Roughly how many bits of security does a 256-bit elliptic curve key (such as P-256 or X25519) provide against classical attacks?
--- solution
Generic attacks on elliptic-curve discrete logarithms (Pollard's rho) take about $\sqrt{2^{256}} = 2^{128}$ operations: **128-bit** security, comparable to AES-128 and RSA-3072.
:::

:::problem
id: cry-hash-enc-encode
title: Hash, encrypt or encode?
difficulty: 1
tags: fundamentals
--- prompt
Which statement is correct?
--- choices
+ Encoding is reversible by anyone, encryption is reversible with a key, and hashing is designed to be one-way
- Hashing is reversible with the right key
- Base64 is a form of encryption
- Encryption and hashing are the same thing
--- solution
Base64 and hex are **encodings** (no secret). AES is **encryption** (needs a key). SHA-256 is a **hash** (no way back, only guessing).
:::

:::problem
id: cry-birthday
title: Birthday bound
difficulty: 2
tags: hashes, collisions
answer: 32
--- prompt
For an ideal 64-bit hash, after roughly $2^n$ random inputs you have about a 50% chance of a collision. What is $n$?
--- solution
The birthday bound is about $\sqrt{2^{64}} = 2^{32}$, so $n = $ **32**. That's why collision resistance needs hashes twice as long as the target security level.
:::

:::problem
id: cry-ecb-pattern
title: Why ECB leaks
difficulty: 1
tags: block ciphers, modes
--- prompt
Why do patterns in an image remain visible after encryption with AES in ECB mode?
--- choices
+ Each 16-byte block is encrypted independently, so identical plaintext blocks give identical ciphertext blocks
- ECB uses a weaker key schedule
- ECB only encrypts every other block
- ECB compresses the data first
--- solution
ECB has no IV and no chaining. Equal inputs give equal outputs, which leaks structure. Use an AEAD mode such as AES-GCM.
:::

:::problem
id: cry-gcm-nonce-reuse
title: GCM nonce reuse
difficulty: 2
tags: aead, nonces
--- prompt
Two messages are encrypted with AES-GCM under the same key **and the same nonce**. What can an attacker do?
--- choices
+ Learn the XOR of the two plaintexts and recover the authentication key, enabling forgeries
- Nothing, GCM is nonce-misuse resistant
- Only learn the message lengths
- Recover the AES key directly
--- solution
The keystream repeats (so $c_1 \oplus c_2 = p_1 \oplus p_2$), and the GHASH authentication key can be solved for, allowing forged ciphertexts. Nonce-misuse-resistant modes such as AES-GCM-SIV exist for situations where uniqueness is hard to guarantee.
:::

:::problem
id: cry-rsa-d
title: Compute an RSA private exponent
difficulty: 3
tags: rsa, number theory
answer: 2753
--- prompt
Textbook RSA with $p = 61$, $q = 53$ and $e = 17$. What is the private exponent $d = e^{-1} \bmod \varphi(n)$?
--- hint
$\varphi(n) = (p-1)(q-1) = 3120$. Find $d$ with $17d \equiv 1 \pmod{3120}$.
--- solution
$\varphi(n) = 60 \times 52 = 3120$. The extended Euclidean algorithm gives $d = 2753$, since $17 \times 2753 = 46801 = 15 \times 3120 + 1$. Answer: **2753**.
:::

:::problem
id: cry-dh-shared
title: Diffie-Hellman by hand
difficulty: 2
tags: diffie-hellman, key exchange
answer: 2
--- prompt
Diffie-Hellman with $p = 23$ and $g = 5$. Alice's secret is $a = 6$ and Bob's is $b = 15$. What shared secret do they compute?
--- hint
Alice sends $A = 5^6 \bmod 23$ and Bob sends $B = 5^{15} \bmod 23$.
--- solution
$A = 5^6 \bmod 23 = 8$ and $B = 5^{15} \bmod 23 = 19$. Alice computes $19^6 \bmod 23 = 2$ and Bob computes $8^{15} \bmod 23 = 2$. Shared secret: **2**.
:::

:::problem
id: cry-password-hash
title: Storing passwords
difficulty: 1
tags: passwords, hashing
--- prompt
Which is the best choice for storing user passwords today?
--- choices
+ Argon2id with a unique salt per password
- SHA-256 with a single global salt
- AES-256 encryption with the key in the config file
- MD5, hashed twice
--- solution
**Argon2id** (or scrypt or bcrypt) is deliberately slow and memory-hard, with per-password salts. Fast hashes allow billions of guesses per second on GPUs; encryption is reversible by anyone with the key.
:::

:::problem
id: cry-length-extension
title: A home-made MAC
difficulty: 2
tags: hashes, mac, length extension
--- prompt
An API signs requests as `SHA256(secret + message)`. What is the problem?
--- choices
+ Length extension: an attacker can compute a valid tag for the message plus appended data without knowing the secret
- SHA-256 is broken
- The tag is too short
- Nothing, it's equivalent to HMAC
--- solution
Merkle–Damgård hashes such as SHA-256 let you continue hashing from a published digest. **HMAC** is designed to prevent this, and SHA-3 isn't vulnerable either.
:::

:::problem
id: cry-forward-secrecy
title: Forward secrecy
difficulty: 2
tags: tls, key exchange
--- prompt
A server's private key is stolen. Under which setup can the attacker **not** decrypt traffic they recorded last year?
--- choices
+ TLS with ephemeral (EC)DHE key exchange, as in all TLS 1.3 connections
- TLS 1.2 with RSA key exchange
- Any TLS version, the key decrypts everything
- Only if the traffic used HTTP/2
--- solution
With ephemeral key exchange, each session key comes from temporary secrets that are deleted afterwards: **forward secrecy**. With RSA key exchange, the long-term key decrypts recorded sessions.
:::

:::problem
id: cry-password-entropy
title: Password entropy
difficulty: 2
tags: passwords, entropy
answer: 71.45
tolerance: 0.1
--- prompt
A password is 12 characters chosen **uniformly at random** from the 62 upper-case letters, lower-case letters and digits. How many bits of entropy does it have? (Two decimal places.)
--- solution
$12 \times \log_2 62 \approx 12 \times 5.954 = $ **71.45** bits. Human-chosen passwords have far less, because they aren't random.
:::

:::problem
id: cry-cert-not-checked
title: Certificate validation
difficulty: 2
tags: pki, tls
--- prompt
Which of these is **not** part of a browser's validation of a server certificate?
--- choices
+ Checking that the server's private key is longer than the client's
- Checking the chain of signatures up to a trusted root
- Checking that the hostname matches a Subject Alternative Name
- Checking the validity dates
--- solution
Clients check the chain, dates, hostname, key usage, revocation and transparency. Clients usually don't have keys of their own in ordinary TLS, and key length comparisons aren't a check.
:::

:::problem
id: cry-encrypt-then-auth-open
title: Why authenticate ciphertexts?
difficulty: 3
tags: aead, interview
--- prompt
Explain why encryption without authentication is dangerous, with an example attack.
--- solution
Unauthenticated ciphertexts can be **modified** and the receiver will decrypt them without noticing. Examples: flipping bits in CTR mode flips the same plaintext bits (change "pay 100" to "pay 900"); in CBC, errors from padding checks create a **padding oracle** that decrypts everything. Authenticated encryption (AES-GCM, ChaCha20-Poly1305, or encrypt-then-MAC) rejects any modified ciphertext before it's processed.
:::

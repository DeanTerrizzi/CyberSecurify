---
id: passwords-and-tls
title: Storing Passwords and Using TLS
summary: Salted slow hashes for passwords, why cracking is so fast otherwise, modern password guidance, and what TLS does and doesn't protect.
minutes: 16
xp: 80
tags: passwords, bcrypt, argon2, tls, https
---

Passwords and TLS are where most people meet cryptography every day, and where developers most often get it wrong.

## Never store passwords, store slow salted hashes

If a database of passwords leaks (and many do), the passwords must not be usable. The rules:

1. **Hash, don't encrypt.** Encryption can be reversed by whoever holds the key.
2. **Salt every password.** A **salt** is a random value stored with each hash. Identical passwords then get different hashes, and precomputed "rainbow tables" become useless.
3. **Use a deliberately slow hash.** Fast hashes like SHA-256 let a single GPU test billions of guesses per second. Password hashes such as **Argon2id**, **scrypt** and **bcrypt** are built to be slow and memory-hungry, with a tunable cost you raise as hardware gets faster.

See what each choice means for an attacker with your hashes:

:::widget password-cracking
{"password": "Summer2024!"}
:::

## What good password policy looks like now

NIST's digital identity guidelines (SP 800-63B), which much of the industry follows, moved away from the old rules. In short: favour **length** over complexity rules, **check new passwords against lists of breached passwords**, don't force periodic changes without evidence of compromise, allow paste so password managers work, and add **MFA**. Better still are **passkeys**, which replace passwords with public-key cryptography that can't be phished.

## TLS in one page

**TLS** (the S in HTTPS) protects data in transit. It gives:

- **Confidentiality**: eavesdroppers can't read the traffic.
- **Integrity**: tampering is detected.
- **Server authentication**: the certificate proves you reached the real site, not an impostor.

It does *not* protect data once it arrives, prove the site is honest, or hide which server you're talking to (the server name is usually visible during the handshake, and IP addresses always are). Only **TLS 1.2 and 1.3** should be used; SSL and TLS 1.0/1.1 were formally deprecated in 2021.

:::exercise
id: bcrypt-store
title: Store passwords with bcrypt
--- prompt
Using the `bcrypt` package, write `hash_password(password)` that returns a bcrypt hash (as `bytes`) using a random salt and a cost factor of **at least 4** (real systems use 12 or more; tests use a low cost to stay fast), and `check_password(password, hashed)` that returns whether the password matches.
--- starter
import bcrypt

def hash_password(password: str) -> bytes:
    pass

def check_password(password: str, hashed: bytes) -> bool:
    pass
--- solution
import bcrypt

def hash_password(password: str) -> bytes:
    return bcrypt.hashpw(password.encode(), bcrypt.gensalt(rounds=4))

def check_password(password: str, hashed: bytes) -> bool:
    return bcrypt.checkpw(password.encode(), hashed)
--- tests
h1 = hash_password("correct horse battery staple")
h2 = hash_password("correct horse battery staple")
assert isinstance(h1, bytes) and h1.startswith(b"$2"), "Return a bcrypt hash such as $2b$04$..."
assert h1 != h2, "The same password must hash differently each time (random salt)"
assert check_password("correct horse battery staple", h1), "The right password must verify"
assert not check_password("Correct horse battery staple", h1), "A different password must fail"
assert int(h1.split(b"$")[2]) >= 4, "Use a cost factor of at least 4"
--- hint
`bcrypt.gensalt(rounds=4)` makes a salt with cost 4; `bcrypt.hashpw(pw.encode(), salt)` hashes; `bcrypt.checkpw(pw.encode(), hashed)` verifies.
:::

:::quiz
Q: What does a per-user salt defend against?
+ Precomputed tables and cracking every user's identical password at once
- Phishing
- Keyloggers
- Weak passwords
E: Salts make every hash unique, so precomputation and batch cracking stop working. They don't make a weak password strong.

Q: Why are bcrypt, scrypt and Argon2id preferred over SHA-256 for passwords?
+ They are deliberately slow (and, for scrypt and Argon2, memory-hungry), so guessing is far more expensive
- They produce longer hashes
- They are encryption algorithms
- They don't need salts
E: Making each guess expensive is the whole point of a password hash.

Q: Which of these does TLS protect? (Select all that apply.)
+ Confidentiality of data in transit
+ Integrity of data in transit
+ The identity of the server, via its certificate
- Data stored in the server's database
E: TLS protects the connection, not what happens to data at either end.
:::

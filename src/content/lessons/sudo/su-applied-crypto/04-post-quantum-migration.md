---
id: post-quantum-migration
title: Migrating to Post-Quantum Cryptography
summary: What a large quantum computer would break, harvest-now-decrypt-later, the 2024 NIST standards, hybrid deployment in TLS and SSH, and how to plan a migration.
minutes: 19
xp: 120
tags: post-quantum, cryptography, ml-kem, ml-dsa, migration, nist
---

A large enough quantum computer, a **cryptographically relevant quantum computer (CRQC)**, would break most of the public-key cryptography the internet runs on. Nobody knows when (or whether) one will exist, but the migration away from vulnerable algorithms takes many years, so it has already begun.

## What breaks and what doesn't

- **Shor's algorithm** solves factoring and discrete logarithms efficiently, breaking **RSA, Diffie-Hellman and elliptic-curve cryptography** (ECDH, ECDSA, Ed25519): key exchange, signatures and certificates.
- **Grover's algorithm** only gives a square-root speed-up for brute-force search, so **symmetric ciphers and hashes survive**. AES-256 and SHA-384 or larger are comfortable long-term choices.

## Harvest now, decrypt later

An adversary can record encrypted traffic today and decrypt it once a CRQC exists. For data that must stay secret for many years (health records, state secrets, intellectual property), the threat is already live. That's why **key exchange is migrating first**.

**Mosca's inequality** frames the urgency: if *x* is how long data must stay secret, *y* how long migration takes and *z* how long until a CRQC exists, you have a problem when **x + y > z**.

## The new standards

In August 2024 NIST published its first post-quantum standards:

| Standard | Algorithm | Use | Based on |
|---|---|---|---|
| FIPS 203 | **ML-KEM** (Kyber) | Key establishment | Module lattices |
| FIPS 204 | **ML-DSA** (Dilithium) | Signatures | Module lattices |
| FIPS 205 | **SLH-DSA** (SPHINCS+) | Signatures | Hash functions |

NIST has also chosen **FN-DSA** (based on Falcon) for compact signatures and, in March 2025, **HQC** as a backup key-establishment algorithm built on different mathematics. Its transition guidance (IR 8547) plans to deprecate quantum-vulnerable public-key algorithms after 2030 and disallow them after 2035.

The new algorithms are larger: an ML-KEM-768 public key is 1,184 bytes (an X25519 key is 32), and an ML-DSA-65 signature is 3,309 bytes (an Ed25519 signature is 64). That matters for certificates, constrained devices and network protocols.

## Hybrid deployment is already here

To hedge against flaws in the new algorithms, deployments combine a classical and a post-quantum key exchange, so an attacker must break both. Major browsers and CDNs negotiate the hybrid **X25519MLKEM768** in TLS by default, OpenSSH made a hybrid ML-KEM key exchange its default in 2025, and messaging apps such as Signal and iMessage have added post-quantum protection. Signatures and PKI, with their many dependencies, are moving more slowly.

## Planning a migration

1. **Inventory** where cryptography is used: protocols, libraries, certificates, hardware, vendors (a cryptographic bill of materials).
2. **Prioritise** by data lifetime and exposure: long-lived secrets on public networks first.
3. Build **crypto agility**: algorithms configurable rather than hard-coded, so the next change is cheaper.
4. **Test** performance and compatibility (bigger handshakes break some middleboxes).
5. **Ask vendors** for their roadmaps, and put post-quantum requirements into procurement.

:::exercise
id: pq-plan
title: Prioritise a post-quantum migration
--- prompt
Write `at_risk(shelf_life, migration_years, years_to_crqc)` implementing Mosca's inequality (`x + y > z`), and `migration_plan(systems, years_to_crqc)`. Each system has `name`, `algorithms` (a list of names), `shelf_life` and `migration_years`. A system needs action if it uses any **quantum-vulnerable** algorithm (any name starting with `RSA`, `ECDSA`, `ECDH`, `DH`, `X25519`, `X448`, `Ed25519` or `Ed448`, except hybrids whose name contains `MLKEM`, which stay safe while either half holds) **and** Mosca's inequality holds. Return their names sorted by urgency, the largest `shelf_life + migration_years - years_to_crqc` first, then by name.
--- starter
VULNERABLE = ("RSA", "ECDSA", "ECDH", "DH", "X25519", "X448", "Ed25519", "Ed448")

def at_risk(shelf_life: float, migration_years: float, years_to_crqc: float) -> bool:
    pass

def migration_plan(systems: list, years_to_crqc: float) -> list:
    pass
--- solution
VULNERABLE = ("RSA", "ECDSA", "ECDH", "DH", "X25519", "X448", "Ed25519", "Ed448")

def at_risk(shelf_life: float, migration_years: float, years_to_crqc: float) -> bool:
    return shelf_life + migration_years > years_to_crqc

def migration_plan(systems: list, years_to_crqc: float) -> list:
    todo = []
    for s in systems:
        vulnerable = any(a.startswith(VULNERABLE) and "MLKEM" not in a for a in s["algorithms"])
        if vulnerable and at_risk(s["shelf_life"], s["migration_years"], years_to_crqc):
            todo.append((-(s["shelf_life"] + s["migration_years"] - years_to_crqc), s["name"]))
    return [name for _, name in sorted(todo)]
--- tests
assert at_risk(10, 5, 12) and not at_risk(1, 2, 12), "x + y > z"
systems = [
    {"name": "patient-records-api", "algorithms": ["ECDHE-X25519", "ECDSA-P256", "AES-256-GCM"], "shelf_life": 25, "migration_years": 4},
    {"name": "marketing-site", "algorithms": ["X25519", "RSA-2048"], "shelf_life": 0.1, "migration_years": 1},
    {"name": "backup-archive", "algorithms": ["AES-256-GCM", "SHA-384"], "shelf_life": 30, "migration_years": 3},
    {"name": "partner-vpn", "algorithms": ["DH-2048", "RSA-3072"], "shelf_life": 8, "migration_years": 6},
    {"name": "new-sso", "algorithms": ["X25519MLKEM768", "ML-DSA-65"], "shelf_life": 10, "migration_years": 5},
]
assert migration_plan(systems, 12) == ["patient-records-api", "partner-vpn"], "Long-lived data first; symmetric-only, short-lived and already-hybrid systems can wait"
assert migration_plan(systems, 40) == [], "Nothing is urgent if a CRQC is 40 years away"
--- hint
`str.startswith` accepts a tuple of prefixes. The hybrid `X25519MLKEM768` starts with `X25519`, so exclude names containing `MLKEM`. Sort with a key of (negative urgency, name).
:::

:::quiz
Q: Which of these does a large quantum computer break?
+ Elliptic-curve Diffie-Hellman key exchange
- AES-256
- SHA-384
- A one-time pad
E: Shor's algorithm breaks RSA, DH and ECC; symmetric primitives survive with large enough keys.

Q: Why is key exchange migrating before signatures?
+ Recorded traffic can be decrypted later (harvest now, decrypt later), while forged signatures only matter once a quantum computer exists
- Signatures are already quantum-safe
- Key exchange is easier to standardise
- Browsers don't use signatures
E: Confidentiality has a retroactive threat; authenticity mostly doesn't.

Q: What does a hybrid key exchange such as X25519MLKEM768 protect against?
+ A failure of either algorithm alone: an attacker has to break both
- Only classical attackers
- Only quantum attackers
- Nothing, it's for compatibility only
E: Hybrids hedge against undiscovered weaknesses in the new algorithms.
:::

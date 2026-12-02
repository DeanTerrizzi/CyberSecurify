---
id: lattices-and-pqc
title: Lattices and Post-Quantum Cryptography
summary: Lattices, short vectors and Learning With Errors; why ML-KEM and ML-DSA rest on them; the other post-quantum families; and building toy LWE encryption.
minutes: 25
xp: 160
tags: lattices, lwe, post-quantum, ml-kem, cryptography, theory
---

The post-quantum standards from the Sudo track rest mostly on one mathematical structure: the **lattice**. This lesson looks inside.

## Lattices

A **lattice** is the set of all integer combinations of some basis vectors $b_1, \dots, b_n$: a regular grid of points in $n$-dimensional space. The same lattice has many bases; "good" bases are short and nearly orthogonal, "bad" ones long and skewed.

Two problems underpin lattice cryptography:

- **Shortest Vector Problem (SVP)**: find the shortest non-zero lattice point.
- **Closest Vector Problem (CVP)**: find the lattice point closest to a given target.

In two dimensions they're easy. In hundreds of dimensions, with only a bad basis, the best known algorithms (classical *and* quantum) take exponential time. The LLL algorithm (1982) finds somewhat short vectors in polynomial time, good enough to break many weak schemes, but its approximation degrades exponentially with dimension; stronger variants (BKZ) trade more time for better vectors, and parameter choices are set against them.

## Learning With Errors

Oded Regev's **Learning With Errors (LWE)** problem (2005) made lattices practical for cryptography: given a random matrix $A$ and $b = As + e \bmod q$, where $e$ is a vector of **small random errors**, find the secret $s$. Without the errors it's simple linear algebra; with them, it's as hard as worst-case lattice problems. **ML-KEM** and **ML-DSA** use **Module-LWE**, a structured version that shrinks keys and speeds everything up (ML-KEM works modulo $q = 3329$).

Regev's encryption of a single bit shows the idea:

1. **Key generation**: public key $(A, b = As + e)$, secret key $s$.
2. **Encrypt** bit $\mu$: pick a random subset of rows; let $u$ be the sum of those rows of $A$ and $v$ the sum of the matching entries of $b$, plus $\mu \cdot \lfloor q/2 \rfloor$.
3. **Decrypt**: compute $v - \langle u, s \rangle \bmod q$. The secret cancels, leaving $\mu \lfloor q/2 \rfloor$ plus a small sum of errors: near $0$ means 0, near $q/2$ means 1.

The errors are the security *and* the engineering constraint: they accumulate, and if they grow past $q/4$ decryption fails. Real schemes budget this "noise" carefully.

## The other families

- **Hash-based signatures** (SLH-DSA): security from hash functions alone; very conservative, but large or slow signatures.
- **Code-based** (Classic McEliece, HQC): based on decoding random linear codes; McEliece has survived since 1978, with enormous public keys.
- **Multivariate** and **isogeny-based** schemes: both suffered spectacular breaks during standardisation. In 2022, Rainbow signatures were broken with "a weekend on a laptop", and the isogeny-based **SIKE** fell to a classical key-recovery attack running in about an hour on a single core. Diversity of assumptions, and patience, matter.

:::exercise
id: toy-lwe
title: Toy LWE encryption
--- prompt
Using the provided `keygen`, write `encrypt(pk, bit, rng)` and `decrypt(sk, ct)` for Regev-style single-bit encryption with `q = 3329`. To encrypt, choose a random subset of rows (each row included with probability 1/2, using `rng.random() < 0.5`), sum those rows of `A` into `u` and the matching entries of `b` into `v`, add `bit * (Q // 2)` to `v`, and reduce everything mod `Q`. Return `(u, v)`. To decrypt, compute `d = (v - <u, s>) mod Q` and return `1` if `d` is closer to `Q // 2` than to `0` (or `Q`), else `0`.
--- starter
import random

Q = 3329

def keygen(n: int, m: int, rng: random.Random, noise: int = 2):
    s = [rng.randrange(Q) for _ in range(n)]
    A = [[rng.randrange(Q) for _ in range(n)] for _ in range(m)]
    b = [(sum(a * x for a, x in zip(row, s)) + rng.randint(-noise, noise)) % Q for row in A]
    return (A, b), s

def encrypt(pk, bit: int, rng: random.Random):
    pass

def decrypt(sk, ct) -> int:
    pass
--- solution
import random

Q = 3329

def keygen(n: int, m: int, rng: random.Random, noise: int = 2):
    s = [rng.randrange(Q) for _ in range(n)]
    A = [[rng.randrange(Q) for _ in range(n)] for _ in range(m)]
    b = [(sum(a * x for a, x in zip(row, s)) + rng.randint(-noise, noise)) % Q for row in A]
    return (A, b), s

def encrypt(pk, bit: int, rng: random.Random):
    A, b = pk
    n = len(A[0])
    u = [0] * n
    v = 0
    for row, bi in zip(A, b):
        if rng.random() < 0.5:
            u = [(x + y) % Q for x, y in zip(u, row)]
            v = (v + bi) % Q
    v = (v + bit * (Q // 2)) % Q
    return u, v

def decrypt(sk, ct) -> int:
    u, v = ct
    d = (v - sum(a * x for a, x in zip(u, sk))) % Q
    return 1 if min(abs(d - Q // 2), abs(d - Q // 2 - 1)) < min(d, Q - d) else 0
--- tests
import random
rng = random.Random(42)
pk, sk = keygen(16, 64, rng)
bits = [rng.getrandbits(1) for _ in range(200)]
assert [decrypt(sk, encrypt(pk, b, rng)) for b in bits] == bits, "Small noise: every bit decrypts correctly"
u, v = encrypt(pk, 1, rng)
assert len(u) == 16 and 0 <= v < Q and all(0 <= x < Q for x in u), "Ciphertext entries are reduced mod q"
noisy_pk, noisy_sk = keygen(16, 64, random.Random(7), noise=400)
noisy_rng = random.Random(8)
errors = sum(decrypt(noisy_sk, encrypt(noisy_pk, b, noisy_rng)) != b for b in bits)
assert errors > 20, "With large errors the noise swamps the message and decryption fails often"
--- hint
In `decrypt`, `d` is either near 0 (or near Q, which wraps around to 0) for a 0 bit, or near `Q // 2` for a 1 bit. Compare the distance to `Q // 2` with the distance to 0, `min(d, Q - d)`.
:::

:::quiz
Q: What makes Learning With Errors hard, when solving $b = As$ is easy?
+ The small random errors added to each equation; without them it's just linear algebra
- The matrix is secret
- The modulus is prime
- Quantum computers can't do multiplication
E: The errors turn an easy linear system into a problem as hard as worst-case lattice problems.

Q: Why did NIST standardise algorithms from more than one mathematical family?
+ To hedge against a breakthrough attack on one family, as happened to SIKE and Rainbow
- Because lattices are too slow everywhere
- To make implementations simpler
- Because each family is quantum-vulnerable
E: Diversity of assumptions is insurance.

Q: In toy LWE encryption, why does decryption fail when the error terms are too large?
+ Summed errors can push the result past q/4, so it lands closer to the wrong value
- The key becomes invalid
- The modulus overflows
- Encryption stops being random
E: Noise management is central to lattice cryptography's parameter choices.
:::

---
id: rsa-and-its-attacks
title: RSA and Its Attacks
summary: The mathematics of RSA, why textbook RSA is insecure, and the classic attacks (small exponents, Håstad's broadcast, shared primes, Bleichenbacher's oracle and faults) with a working broadcast attack.
minutes: 26
xp: 160
tags: rsa, number theory, cryptanalysis, crt, padding oracle
---

RSA (Rivest, Shamir and Adleman, 1977; independently discovered at GCHQ by Clifford Cocks in 1973) was the first practical public-key cryptosystem, and it still secures a large share of the world's certificates. Its history of attacks is also the best education in how cryptography fails: almost none of them break the underlying mathematics; they break how it's used.

## The scheme

1. Choose large primes $p$ and $q$; let $n = pq$ and $\varphi(n) = (p-1)(q-1)$.
2. Choose $e$ with $\gcd(e, \varphi(n)) = 1$ (usually $e = 65537$).
3. Compute $d = e^{-1} \bmod \varphi(n)$.
4. Encrypt $c = m^e \bmod n$; decrypt $m = c^d \bmod n$. Signing is the reverse: $s = m^d$, verified by $s^e \equiv m$.

Correctness follows from Euler's theorem; security rests on the belief that recovering $m$ from $c$ (or $d$ from $n$ and $e$) needs factoring $n$, which no known classical algorithm does efficiently for 2048-bit moduli. Shor's algorithm would, on a large quantum computer.

:::widget rsa-toy
:::

## Why textbook RSA is broken

- **Deterministic**: the same message always gives the same ciphertext, so an attacker can test guesses.
- **Malleable**: $c \cdot 2^e \bmod n$ decrypts to $2m$, so ciphertexts can be manipulated meaningfully.
- **Small messages with small $e$**: if $m^e < n$, then $c = m^e$ over the integers, and an ordinary $e$-th root recovers $m$.

Real systems pad: **OAEP** for encryption and **PSS** for signatures.

## The classic attacks

- **Håstad's broadcast attack**: send the same message with $e = 3$ to three recipients with different moduli, and the Chinese Remainder Theorem combines the three ciphertexts into $m^3 \bmod n_1 n_2 n_3$. Since $m < n_i$, this equals $m^3$ exactly, and a cube root reveals $m$.
- **Shared primes**: if two keys share a prime, $\gcd(n_1, n_2)$ factors both instantly. In 2012 researchers ran this across the internet's TLS and SSH keys and could factor the RSA keys of about 0.5% of TLS hosts, mostly embedded devices with poor randomness at first boot.
- **Weak key generation**: the 2017 **ROCA** flaw in an Infineon library made keys factorable from the public key alone, affecting smart cards (including Estonia's national ID cards) and security chips.
- **Small private exponents** (Wiener's attack via continued fractions) and **close primes** (Fermat factorisation).
- **Bleichenbacher's attack** (1998): a server that reveals whether PKCS#1 v1.5 padding was valid is a decryption oracle; variants reappeared for decades (ROBOT, 2017).
- **Fault attacks**: one faulty CRT signature computation can reveal a factor through a gcd.

:::exercise
id: hastad-broadcast
title: Håstad's broadcast attack
--- prompt
The same message was encrypted with textbook RSA and `e = 3` to three recipients. Write `crt(residues, moduli)` (the Chinese Remainder Theorem for pairwise coprime moduli), `iroot(x, k)` (the exact integer `k`-th root, rounded down, for big integers; don't use floats), and `hastad(pairs)` which takes three `(n, c)` pairs and returns the message `m` as an integer.
--- starter
def crt(residues: list, moduli: list) -> int:
    pass

def iroot(x: int, k: int) -> int:
    pass

def hastad(pairs: list) -> int:
    pass
--- solution
def crt(residues: list, moduli: list) -> int:
    N = 1
    for n in moduli:
        N *= n
    x = 0
    for r, n in zip(residues, moduli):
        Ni = N // n
        x += r * Ni * pow(Ni, -1, n)
    return x % N

def iroot(x: int, k: int) -> int:
    lo, hi = 0, 1 << (x.bit_length() // k + 1)
    while lo < hi:
        mid = (lo + hi + 1) // 2
        if mid ** k <= x:
            lo = mid
        else:
            hi = mid - 1
    return lo

def hastad(pairs: list) -> int:
    ns = [n for n, _ in pairs]
    cs = [c for _, c in pairs]
    return iroot(crt(cs, ns), 3)
--- tests
import random
rng = random.Random(2026)
def is_prime(n):
    if n < 2: return False
    for p in (2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37):
        if n % p == 0: return n == p
    d, s = n - 1, 0
    while d % 2 == 0: d //= 2; s += 1
    for a in (2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37):
        x = pow(a, d, n)
        if x in (1, n - 1): continue
        for _ in range(s - 1):
            x = pow(x, 2, n)
            if x == n - 1: break
        else:
            return False
    return True
def prime(bits):
    while True:
        p = rng.getrandbits(bits) | (1 << (bits - 1)) | 1
        if p % 3 == 2 and is_prime(p): return p
moduli = [prime(64) * prime(64) for _ in range(3)]
m = int.from_bytes(b"attack at dawn", "big")
pairs = [(n, pow(m, 3, n)) for n in moduli]
assert all(m ** 3 > n for n in moduli), "Each ciphertext alone wrapped around its modulus"
assert crt([2, 3, 2], [3, 5, 7]) == 23, "The textbook CRT example"
assert iroot(27, 3) == 3 and iroot(26, 3) == 2 and iroot(10 ** 300, 3) == 10 ** 100, "Exact big-integer roots"
assert hastad(pairs) == m, "Recovered the broadcast message"
assert hastad(pairs).to_bytes(14, "big") == b"attack at dawn"
--- hint
For CRT, with N the product of the moduli, add up `r * (N // n) * pow(N // n, -1, n)` and reduce mod N. For the root, binary search on integers: keep the largest `mid` with `mid ** k <= x`.
:::

:::quiz
Q: Why does textbook RSA fail to hide which of two known messages was encrypted?
+ It's deterministic: the attacker can encrypt both candidates with the public key and compare
- The key is too short
- RSA can't encrypt text
- The modulus is public
E: Randomised padding (OAEP) fixes this.

Q: Two RSA moduli share a prime factor. How fast can an attacker factor them?
+ Instantly: a single gcd computation reveals the shared prime
- It takes as long as factoring either one
- It's impossible
- Only with a quantum computer
E: Batch-gcd across millions of keys found real weak keys in 2012.

Q: What did Bleichenbacher's 1998 attack exploit?
+ A server revealing whether decrypted PKCS#1 v1.5 padding was valid, acting as a decryption oracle
- Small public exponents
- Shared primes
- Quantum computing
E: Padding oracles keep returning in new forms, such as ROBOT in 2017.
:::

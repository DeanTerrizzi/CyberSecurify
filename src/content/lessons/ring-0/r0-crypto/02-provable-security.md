---
id: provable-security
title: Provable Security
summary: How cryptographers define "secure": perfect secrecy, computational security, security games such as IND-CPA, IND-CCA2 and EUF-CMA, reductions, and what proofs do and don't promise.
minutes: 23
xp: 150
tags: cryptography, provable security, ind-cpa, reductions, theory
---

"Unbreakable" means nothing until you say *against whom* and *in what sense*. Modern cryptography replaced intuition with **definitions** and **proofs**: a scheme is secure if no efficient adversary can win a precisely defined game with more than negligible advantage, assuming some problem is hard.

## Perfect secrecy

Shannon (1949) defined **perfect secrecy**: the ciphertext reveals nothing about the plaintext, even to an adversary with unlimited computing power. The **one-time pad** achieves it, and Shannon proved the price: the key must be at least as long as the message and never reused. That's why practical cryptography settles for **computational** security.

## Computational security

A scheme is secure if every **probabilistic polynomial-time** adversary has only **negligible advantage** (smaller than any inverse polynomial in the security parameter). Concretely, "128-bit security" means the best known attack needs on the order of $2^{128}$ operations.

## Security as a game

Security notions are games between a **challenger** and an **adversary**:

- **IND-CPA** (indistinguishability under chosen-plaintext attack): the adversary may encrypt anything it likes; it then submits two messages $m_0, m_1$, receives the encryption of one chosen at random, and must guess which. The scheme is secure if no efficient adversary guesses correctly with probability noticeably above $\tfrac{1}{2}$.
- **IND-CCA2**: the same, but the adversary may also ask for decryptions of any ciphertext except the challenge. This captures padding-oracle-style attacks; authenticated encryption gives it.
- **EUF-CMA** for signatures: after seeing signatures on messages of its choice, the adversary can't produce a valid signature on any new message.

One immediate consequence: **any deterministic encryption scheme fails IND-CPA**. The adversary encrypts $m_0$ itself and compares it with the challenge. That single observation explains ECB's penguin, textbook RSA's weakness, and why nonces and randomised padding exist.

## Reductions

Proofs take the form "if an efficient adversary $\mathcal{A}$ breaks scheme $S$, we can build an efficient algorithm $\mathcal{B}$ that uses $\mathcal{A}$ to solve a hard problem $P$" (factoring, discrete logarithms, LWE, or distinguishing a block cipher from a random permutation). Since we believe $P$ is hard, $\mathcal{A}$ can't exist. Reductions can be **tight** or lose a lot of advantage along the way, which affects how large parameters must be.

Some proofs model hash functions as perfectly random functions (the **random oracle model**); proofs in the **standard model** avoid that idealisation, at some cost.

## What proofs don't cover

A proof is about a mathematical model. Real breaks often live outside it: side channels (timing, power, cache), implementation bugs, misuse (nonce reuse, wrong mode), bad randomness, and the gap between the model and the protocol as deployed. Provable security narrows where to look for problems; it doesn't end the search.

:::exercise
id: ind-cpa-game
title: Win the IND-CPA game
--- prompt
Write `adversary(enc, challenge)` for the IND-CPA game. `enc(m)` encrypts any message you choose; `challenge(m0, m1)` returns the encryption of one of them (chosen secretly at random). Return `0` if you think it encrypted `m0`, otherwise `1`. Your adversary should win **every time** against a deterministic scheme. (Against a properly randomised scheme, no strategy can do meaningfully better than chance, and the tests check that too.)
--- starter
def adversary(enc, challenge) -> int:
    pass
--- solution
def adversary(enc, challenge) -> int:
    m0, m1 = b"attack at dawn!!", b"retreat at dusk!"
    c = challenge(m0, m1)
    return 0 if enc(m0) == c else 1
--- tests
import os, random
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
key = os.urandom(16)
def ecb(m):
    e = Cipher(algorithms.AES(key), modes.ECB()).encryptor()
    return e.update(m.ljust(16, b"\0")[:16]) + e.finalize()
def gcm(m):
    n = os.urandom(12)
    return n + AESGCM(key).encrypt(n, m, None)
def play(scheme, rounds=200):
    wins = 0
    for _ in range(rounds):
        b = random.getrandbits(1)
        def challenge(m0, m1, b=b):
            assert len(m0) == len(m1), "The two messages must have the same length"
            return scheme(m1 if b else m0)
        wins += adversary(scheme, challenge) == b
    return wins / rounds
assert play(ecb) == 1.0, "Deterministic encryption loses every IND-CPA game"
rate = play(gcm)
assert 0.3 < rate < 0.7, "Randomised encryption leaves the adversary guessing"
--- hint
Pick two different messages of equal length, get the challenge ciphertext, and encrypt `m0` yourself. If the scheme is deterministic, the ciphertexts match exactly when the challenger chose `m0`.
:::

:::quiz
Q: What does Shannon's theorem say about perfect secrecy?
+ It requires a key at least as long as all the messages it protects, never reused
- It's impossible
- It requires 128-bit keys
- It only works for numbers
E: Hence the one-time pad's impracticality and the move to computational security.

Q: Why can no deterministic encryption scheme be IND-CPA secure?
+ The adversary can encrypt a candidate message itself and compare it with the challenge ciphertext
- Deterministic schemes use short keys
- IND-CPA forbids block ciphers
- Deterministic schemes can't decrypt
E: Randomness (nonces, IVs, padding) is required for CPA security.

Q: A scheme has a valid IND-CCA2 proof, but a deployment leaks timing information during decryption. What follows?
+ The proof doesn't cover the side channel; the deployment may still be attackable
- The scheme is broken mathematically
- The proof guarantees safety anyway
- IND-CCA2 includes timing attacks
E: Proofs are about models; side channels live outside them.
:::

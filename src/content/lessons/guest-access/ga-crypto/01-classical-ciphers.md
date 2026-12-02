---
id: classical-ciphers
title: Classical Ciphers and How They Break
summary: Caesar, substitution and Vigenère ciphers, the statistics that crack them, and the lessons modern cryptography learned from them.
minutes: 16
xp: 80
tags: cryptography, caesar, vigenere, frequency analysis
---

Every cipher before the computer age was eventually broken, usually by statistics. Studying how they fell teaches the ideas modern cryptography is built on, and CTF competitions still love them.

## Caesar and substitution

The **Caesar cipher** shifts every letter by a fixed amount: with a shift of 3, `A` becomes `D`. There are only 26 possible keys, so you can simply try them all. That's a **brute-force** attack, and it works whenever the key space is small.

A general **substitution cipher** maps each letter to any other letter: $26! \approx 4 \times 10^{26}$ possible keys, far too many to try. Yet it still falls in minutes to **frequency analysis**. In English, `E` is the most common letter (about 12.7% of letters), then `T`, `A`, `O`. Encryption by substitution changes the letters but not their frequencies, so the most common ciphertext letter is probably `E`.

## Vigenère

The **Vigenère cipher** uses a keyword, shifting each letter by the next letter of the key. Because the same plaintext letter encrypts differently depending on its position, single-letter frequencies flatten out. It was called "the indecipherable cipher" for three centuries. But once you know the key length, every k-th letter is a plain Caesar cipher, and the key length shows up statistically through the **index of coincidence**: the chance that two random letters from a text are equal (about 0.066 for English, 0.038 for random letters).

Encrypt your own text, then watch both ciphers fall:

:::widget cipher-cracker
{"mode": "caesar"}
:::

## The lessons that survived

1. **Kerckhoffs's principle**: a system should be secure even if everything except the key is public. Never rely on a secret algorithm.
2. **Key space matters**, but isn't enough: substitution had a huge key space and still fell to statistics.
3. **Patterns leak.** Good ciphers make ciphertext look random, so statistics find nothing. You'll see the same failure in a modern cipher misused (the ECB penguin) later on.
4. **The one-time pad** (a truly random key as long as the message, used once) is mathematically unbreakable. Reuse the key even once and it breaks immediately, which is exactly what happened to Soviet messages decrypted by the US Venona project.

:::exercise
id: crack-caesar
title: Crack a Caesar cipher automatically
--- prompt
Write `crack_caesar(ciphertext)` that returns the most likely plaintext. Try all 26 shifts and score each candidate with the **chi-squared statistic** against English letter frequencies (lower is more English-like). Keep non-letters and letter case as they are.
--- starter
ENGLISH = [0.0817, 0.0149, 0.0278, 0.0425, 0.127, 0.0223, 0.0202, 0.0609, 0.0697, 0.0015, 0.0077, 0.0403, 0.0241,
           0.0675, 0.0751, 0.0193, 0.001, 0.0599, 0.0633, 0.0906, 0.0276, 0.0098, 0.0236, 0.0015, 0.0197, 0.0007]

def shift(text: str, k: int) -> str:
    out = []
    for c in text:
        if c.isalpha():
            base = ord("A") if c.isupper() else ord("a")
            out.append(chr((ord(c) - base + k) % 26 + base))
        else:
            out.append(c)
    return "".join(out)

def chi_squared(text: str) -> float:
    pass

def crack_caesar(ciphertext: str) -> str:
    pass
--- solution
ENGLISH = [0.0817, 0.0149, 0.0278, 0.0425, 0.127, 0.0223, 0.0202, 0.0609, 0.0697, 0.0015, 0.0077, 0.0403, 0.0241,
           0.0675, 0.0751, 0.0193, 0.001, 0.0599, 0.0633, 0.0906, 0.0276, 0.0098, 0.0236, 0.0015, 0.0197, 0.0007]

def shift(text: str, k: int) -> str:
    out = []
    for c in text:
        if c.isalpha():
            base = ord("A") if c.isupper() else ord("a")
            out.append(chr((ord(c) - base + k) % 26 + base))
        else:
            out.append(c)
    return "".join(out)

def chi_squared(text: str) -> float:
    letters = [c for c in text.upper() if "A" <= c <= "Z"]
    n = len(letters)
    if n == 0:
        return float("inf")
    counts = [0] * 26
    for c in letters:
        counts[ord(c) - 65] += 1
    return sum((counts[i] - ENGLISH[i] * n) ** 2 / (ENGLISH[i] * n) for i in range(26))

def crack_caesar(ciphertext: str) -> str:
    return min((shift(ciphertext, -k) for k in range(26)), key=chi_squared)
--- tests
plain = "Attackers only need to be right once, but defenders must be right every time. Patch early and monitor everything."
for k in (1, 7, 13, 25):
    assert crack_caesar(shift(plain, k)) == plain, f"Failed to crack a shift of {k}"
assert crack_caesar(shift("Meet me at the old turtle pond at noon tomorrow", 3)) == "Meet me at the old turtle pond at noon tomorrow", "Should also work on a short sentence"
assert chi_squared("") == float("inf"), "Text with no letters can't be scored"
--- hint
For each of the 26 shifts, decrypt with `shift(ciphertext, -k)` and compute the chi-squared distance: the sum over letters of (observed − expected)² ÷ expected, where expected = frequency × number of letters. Keep the candidate with the smallest score.
:::

:::quiz
Q: How many keys must you try to brute-force a Caesar cipher?
= 26
E: Only 26 shifts exist (one of which, zero, leaves the text unchanged).

Q: Why does frequency analysis break a simple substitution cipher despite its huge key space?
+ Substitution changes letters but preserves their frequencies, so common letters stay common
- The key space is actually small
- Computers can try all 26! keys quickly
- English has no repeated letters
E: Statistics bypass the key space entirely.

Q: What does Kerckhoffs's principle say?
+ A system should stay secure even if everything except the key is public
- Algorithms should be kept secret
- Keys should be as short as possible
- Every message needs a new algorithm
E: Security must rest on the key alone. Secret algorithms get reverse-engineered.
:::

---
category: reversing
---

:::problem
id: ctf-rev-hex
title: Hard-coded
difficulty: 1
tags: python, strings
flag: CY{h4rdc0d3d_s3cr3ts_l34k}
--- prompt
A licence check from an internal Python tool:

```python
def check(key: str) -> bool:
    return key == bytes.fromhex("43597b6834726463306433645f733363723374735f6c33346b7d").decode()
```

What key does it accept?
--- hint
`bytes.fromhex(...)` turns hex pairs back into bytes.
--- solution
Decoding the hex gives the key, which is the flag. Secrets embedded in programs (keys, passwords, tokens) can always be extracted by anyone who has the program.
:::

:::problem
id: ctf-rev-backwards
title: Read it backwards
difficulty: 1
tags: python
flag: CY{b4ckw4rds_1s_n0t_s3cur3}
--- prompt
```python
def check(pw: str) -> bool:
    return pw[::-1] == "}3ruc3s_t0n_s1_sdr4wkc4b{YC"
```

What password passes?
--- hint
`pw[::-1]` reverses a string.
--- solution
The function compares the reversed input with a constant, so reversing the constant gives the password. Obfuscation that a single line reverses provides no security.
:::

:::problem
id: ctf-rev-xor-js
title: A different key every time
difficulty: 2
tags: javascript, xor
flag: CY{p0s1t10n_d3p3nd3nt_x0r}
--- prompt
From the JavaScript of a browser-based crackme:

```javascript
const enc = [78, 77, 96, 82, 25, 67, 6, 74, 116, 124, 61, 5, 5, 91, 31, 69, 19, 224, 184, 252, 237, 255, 223, 158, 199, 193];
const check = (s) =>
  s.length === enc.length &&
  [...s].every((c, i) => (c.charCodeAt(0) ^ ((i * 7 + 13) & 0xff)) === enc[i]);
```

What input passes?
--- hint
The key for position `i` is `(i * 7 + 13) & 0xff`.
--- hint
XOR is its own inverse: `char = enc[i] ^ key(i)`.
--- solution
Each character is XORed with a key that depends on its position. XORing each `enc[i]` with the same key recovers the input: `String.fromCharCode(...enc.map((e, i) => e ^ ((i * 7 + 13) & 255)))`.
:::

:::problem
id: ctf-rev-asm-pin
title: Four digits
difficulty: 2
tags: assembly, x86
flag: CY{4821}
--- prompt
A door controller checks a four-digit PIN with this routine. The flag is the PIN: `CY{pin}`.

```nasm
check_pin:
  mov ecx, 0              ; i = 0
  mov eax, 0              ; n = 0
loop:
  movzx edx, byte [pin+ecx]
  sub edx, 0x30           ; ASCII digit -> value
  imul eax, eax, 10
  add eax, edx            ; n = n * 10 + digit
  inc ecx
  cmp ecx, 4
  jne loop
  xor eax, 0x5A5A
  cmp eax, 0x488F
  jne fail
  mov eax, 1
  ret
fail:
  mov eax, 0
  ret
```
--- hint
The loop turns the four ASCII digits into one number, then XORs it with 0x5A5A.
--- hint
XOR is reversible: n = 0x488F XOR 0x5A5A.
--- solution
The loop builds the decimal number from the digits, then checks `n XOR 0x5A5A == 0x488F`. XORing back gives n = 0x12D5 = **4821**. Try it in the Assembly Stepper lab's style of reasoning: work backwards from the final comparison.
:::

:::problem
id: ctf-rev-modular
title: Multiply, add, mask
difficulty: 3
tags: c, modular arithmetic
flag: CY{m0dul4r_1nv3rs3s_rul3}
--- prompt
```c
static const unsigned char tbl[] = {88, 114, 96, 126, 83, 63, 54, 119, 111, 33, 28, 90, 5, 61, 104, 33, 40, 104, 40, 28, 33, 54, 119, 104, 110};

int check(const char *in) {
    for (size_t i = 0; i < sizeof tbl; i++)
        if ((((unsigned char)in[i] * 7 + 3) & 0x7f) != tbl[i]) return 0;
    return in[sizeof tbl] == '\0';
}
```

What input passes?
--- hint
`& 0x7f` is arithmetic modulo 128. Each character satisfies `7c + 3 ≡ tbl[i] (mod 128)`.
--- hint
7 has an inverse modulo 128 because gcd(7, 128) = 1. Find it, then c = (tbl[i] − 3) × 7⁻¹ mod 128.
--- solution
Since $7 \times 55 = 385 = 3 \times 128 + 1$, the inverse of 7 modulo 128 is 55. Each character is $c = (t - 3) \times 55 \bmod 128$, which recovers the flag (all its characters are ASCII, below 128).
:::

:::problem
id: ctf-rev-hash-trace
title: Leaky checksum
difficulty: 3
tags: python, hashing
flag: CY{djb2_1s_n0t_a_c1ph3r}
--- prompt
A debug build of a licence checker logs its running hash after every character:

```python
EXPECTED = [
    177640, 5862209, 193453020, 2088982464,
    216944682, 2864207308, 29560702, 975503261,
    2126836590, 1466130849, 1137677856, 3183630990,
    1980607614, 935541938, 808112977, 897924562,
    3861706865, 2882275060, 625796517, 3471415989,
    2887578045, 800795024, 656432130, 187423935
]

def check(key: str) -> bool:
    acc, trace = 5381, []
    for ch in key:
        acc = (acc * 33 + ord(ch)) & 0xFFFFFFFF
        trace.append(acc)
    return trace == EXPECTED
```

Recover the key.
--- hint
Each step is `acc_new = acc_old * 33 + ord(ch)` (mod 2³²). You know both acc values.
--- hint
`ord(ch) = (acc_new - acc_old * 33) mod 2**32`, starting from 5381.
--- solution
This is the djb2 hash, exposed one step at a time. Since every intermediate value is known, each character is simply `(acc_i − 33·acc_{i−1}) mod 2^32`. Non-cryptographic hashes are fine for hash tables, never for secrets, and leaking intermediate state makes inversion trivial.
:::

:::problem
id: ctf-rev-vm
title: A tiny virtual machine
difficulty: 4
tags: virtual machine, python
flag: CY{v1rtu4l_m4ch1n3s_h1d3_l0g1c}
--- prompt
Malware authors hide logic inside custom virtual machines. Here's a small one and its program:

```python
PROGRAM = [
    ("LOAD", 0), ("XOR", 234), ("ADD", 73), ("CHECK", 242),
    ("LOAD", 1), ("XOR", 124), ("ADD", 72), ("CHECK", 109),
    ("LOAD", 2), ("XOR", 236), ("ADD", 22), ("CHECK", 173),
    ("LOAD", 3), ("XOR", 227), ("ADD", 26), ("CHECK", 175),
    ("LOAD", 4), ("XOR", 187), ("ADD", 97), ("CHECK", 235),
    ("LOAD", 5), ("XOR", 212), ("ADD", 111), ("CHECK", 21),
    ("LOAD", 6), ("XOR", 171), ("ADD", 242), ("CHECK", 209),
    ("LOAD", 7), ("XOR", 120), ("ADD", 121), ("CHECK", 134),
    ("LOAD", 8), ("XOR", 59), ("ADD", 127), ("CHECK", 142),
    ("LOAD", 9), ("XOR", 58), ("ADD", 27), ("CHECK", 113),
    ("LOAD", 10), ("XOR", 159), ("ADD", 115), ("CHECK", 51),
    ("LOAD", 11), ("XOR", 107), ("ADD", 140), ("CHECK", 146),
    ("LOAD", 12), ("XOR", 222), ("ADD", 108), ("CHECK", 86),
    ("LOAD", 13), ("XOR", 57), ("ADD", 224), ("CHECK", 58),
    ("LOAD", 14), ("XOR", 64), ("ADD", 94), ("CHECK", 134),
    ("LOAD", 15), ("XOR", 183), ("ADD", 56), ("CHECK", 190),
    ("LOAD", 16), ("XOR", 136), ("ADD", 98), ("CHECK", 72),
    ("LOAD", 17), ("XOR", 22), ("ADD", 233), ("CHECK", 14),
    ("LOAD", 18), ("XOR", 80), ("ADD", 229), ("CHECK", 8),
    ("LOAD", 19), ("XOR", 202), ("ADD", 16), ("CHECK", 165),
    ("LOAD", 20), ("XOR", 137), ("ADD", 56), ("CHECK", 25),
    ("LOAD", 21), ("XOR", 26), ("ADD", 109), ("CHECK", 152),
    ("LOAD", 22), ("XOR", 3), ("ADD", 191), ("CHECK", 38),
    ("LOAD", 23), ("XOR", 7), ("ADD", 189), ("CHECK", 241),
    ("LOAD", 24), ("XOR", 143), ("ADD", 110), ("CHECK", 62),
    ("LOAD", 25), ("XOR", 153), ("ADD", 171), ("CHECK", 160),
    ("LOAD", 26), ("XOR", 148), ("ADD", 53), ("CHECK", 217),
    ("LOAD", 27), ("XOR", 204), ("ADD", 243), ("CHECK", 158),
    ("LOAD", 28), ("XOR", 65), ("ADD", 180), ("CHECK", 36),
    ("LOAD", 29), ("XOR", 210), ("ADD", 110), ("CHECK", 31),
    ("LOAD", 30), ("XOR", 125), ("ADD", 249), ("CHECK", 249),
]

def run(program, s):
    reg = 0
    for op, arg in program:
        if op == "LOAD":
            if arg >= len(s): return False
            reg = ord(s[arg])
        elif op == "XOR": reg ^= arg
        elif op == "ADD": reg = (reg + arg) & 0xFF
        elif op == "CHECK":
            if reg != arg: return False
    return len(s) == 31
```

Find the input for which `run(PROGRAM, s)` returns `True`.
--- hint
Each group of four instructions checks one character: `((c ^ k) + a) & 0xFF == v`.
--- hint
Undo it in reverse: `c = ((v - a) & 0xFF) ^ k`.
--- solution
Every character goes through XOR, then ADD, then CHECK. Inverting each group, $c = ((v - a) \bmod 256) \oplus k$, recovers the input one character at a time. Real VM-based obfuscation is the same idea at scale: understand the instruction set, then lift or invert the program.
:::

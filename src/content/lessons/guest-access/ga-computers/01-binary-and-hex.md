---
id: binary-and-hex
title: Bits, Bytes and Hex
summary: How computers store everything as bits, why security people read hexadecimal fluently, and what XOR does.
minutes: 14
xp: 60
tags: binary, hexadecimal, xor, fundamentals
---

Every file, packet, password and piece of malware is, underneath, a sequence of **bits**: 0s and 1s. Security work constantly drops down to that level: a packet capture, a memory dump, a suspicious file. You don't need to read raw bits all day, but you do need to be fluent in the shorthand everyone uses for them: **hexadecimal**.

## Bits and bytes

A **bit** is a single 0 or 1. Eight bits make a **byte**, which can hold $2^8 = 256$ different values, from 0 to 255. Each position in a byte is worth a power of two:

| Bit value | 128 | 64 | 32 | 16 | 8 | 4 | 2 | 1 |
|---|---|---|---|---|---|---|---|---|
| `01000001` | 0 | 1 | 0 | 0 | 0 | 0 | 0 | 1 |

$64 + 1 = 65$, which is the code for the letter **A** in ASCII.

## Why hexadecimal?

Binary is long and error-prone to read. **Hexadecimal** (base 16) uses the digits 0–9 and the letters a–f for ten to fifteen. One hex digit is exactly four bits, so one byte is exactly two hex digits:

$$\texttt{0100\,0001}_2 = \texttt{41}_{16} = 65_{10}$$

That neat fit is why every tool shows bytes in hex: Wireshark, hex editors, debuggers, `xxd` on Linux. You will often see hex written with a `0x` prefix (`0x41`) or with `\x` in front of each byte (`\x41`).

Some hex worth recognising on sight:

- `7f 45 4c 46` spells `\x7fELF`: the start of every Linux executable.
- `4d 5a` is `MZ`: the start of every Windows executable.
- `25 50 44 46` is `%PDF`.

These **magic numbers** at the start of files tell analysts what a file really is, whatever its name says.

:::widget encoding-workbench
{"input": "4d 5a 90 00 03 00", "op": "from-hex"}
:::

## XOR: the operation behind a lot of cryptography

**XOR** (exclusive or) compares two bits: the result is 1 if they differ, 0 if they match.

| a | b | a XOR b |
|---|---|---|
| 0 | 0 | 0 |
| 0 | 1 | 1 |
| 1 | 0 | 1 |
| 1 | 1 | 0 |

It has a magic property: XOR with the same key twice gives back the original, because $x \oplus k \oplus k = x$. That's why XOR sits at the heart of stream ciphers, one-time pads and a lot of simple malware obfuscation. It is also why reusing an XOR key is fatal: XOR two ciphertexts made with the same key and the key cancels out, leaving the XOR of the two plaintexts.

:::callout interview Interview insight
Being able to convert 0xff to 255 or 0x10 to 16 in your head, and knowing that two hex digits make a byte, is assumed in SOC, forensics and malware-analysis interviews. It also makes you much faster at reading log entries full of encoded data.
:::

:::exercise
id: xor-hex
title: XOR two hex strings
--- prompt
Write `xor_hex(a, b)` that takes two hex strings of the same length, XORs the bytes they represent, and returns the result as a lowercase hex string.

For example, `xor_hex("ff00", "0f0f")` is `"f00f"`.
--- starter
def xor_hex(a: str, b: str) -> str:
    # Hint: bytes.fromhex() and bytes.hex() are your friends.
    pass
--- solution
def xor_hex(a: str, b: str) -> str:
    x, y = bytes.fromhex(a), bytes.fromhex(b)
    return bytes(i ^ j for i, j in zip(x, y)).hex()
--- tests
assert xor_hex("ff00", "0f0f") == "f00f", "ff00 XOR 0f0f should be f00f"
assert xor_hex("00", "00") == "00", "Zero XOR zero is zero"
assert xor_hex("1c0111001f010100061a024b53535009181c", "686974207468652062756c6c277320657965") == "746865206b696420646f6e277420706c6179", "Check the longer example"
k = "5a5a5a5a"
assert xor_hex(xor_hex("deadbeef", k), k) == "deadbeef", "XORing twice with the same key should give back the original"
--- hint
`bytes.fromhex("ff00")` gives `b"\xff\x00"`. Combine the two byte strings with `zip`, XOR each pair with `^`, and turn the result back into hex with `.hex()`.
:::

:::quiz
Q: What is 0x2A in decimal?
= 42
E: 2 × 16 + 10 = 42.

Q: How many hex digits are needed to write one byte?
= 2
E: Each hex digit holds 4 bits, and a byte has 8.

Q: A file named invoice.pdf starts with the bytes 4d 5a. What is it most likely to be?
- A PDF document
+ A Windows executable renamed to look like a PDF
- A Linux executable
- A ZIP archive
E: MZ (4d 5a) is the signature of Windows executables. Analysts check magic bytes precisely because names and extensions can lie.

Q: What do you get when you XOR any value with itself?
+ Zero
- The same value
- All ones
- It depends on the value
E: Every bit matches itself, so every result bit is 0.
:::

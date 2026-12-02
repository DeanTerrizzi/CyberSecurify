---
id: encodings
title: Text, Base64 and Other Encodings
summary: ASCII and UTF-8, Base64 and URL encoding, why attackers love encodings, and why encoding is never encryption.
minutes: 15
xp: 60
tags: encoding, base64, utf-8, url encoding
---

Computers store numbers. Text, images and URLs are all agreements about how to turn numbers into something more useful. These agreements are called **encodings**, and they show up everywhere in security: obfuscated malware, web attacks that slip past filters, tokens and cookies, and alerts full of strange strings that turn out to be ordinary text in disguise.

## ASCII and UTF-8

**ASCII** maps 128 characters to numbers: `A` is 65 (0x41), `a` is 97 (0x61), `0` is 48 (0x30), a space is 32 (0x20). It covers English and not much else.

**UTF-8** extends it to every character in Unicode, using one to four bytes per character. Plain ASCII text is already valid UTF-8, which is a big reason UTF-8 won. An emoji like 🐢 takes four bytes.

:::callout warning Look-alike characters
Unicode includes characters that look identical to Latin letters, such as the Cyrillic "а" (U+0430) next to the Latin "a". Attackers register look-alike domain names with them, and browsers defend by showing such names in their raw `xn--` form.
:::

## Base64

Many systems were designed to carry text, not arbitrary bytes: email, URLs, JSON, HTTP headers. **Base64** lets binary data travel through them by rewriting every 3 bytes (24 bits) as 4 characters, each carrying 6 bits, from a 64-character alphabet: A–Z, a–z, 0–9, `+` and `/`. When the input isn't a multiple of three bytes, `=` signs pad the end.

You can spot Base64 by its alphabet and length (a multiple of 4, often ending in `=`). It grows data by a third. The **URL-safe** variant swaps `+` and `/` for `-` and `_`, which is what JSON Web Tokens use.

Attackers use Base64 constantly, not to hide anything from a skilled analyst but to dodge naive filters and keep payloads intact. Encoded PowerShell (`powershell -enc ...`) is a classic: the command is Base64 of UTF-16 text.

## URL encoding

URLs reserve some characters (`/`, `?`, `&`, `=`, `#`, spaces). Others are written as `%` followed by two hex digits: a space is `%20`, `<` is `%3C`, `'` is `%27`. Web attacks often arrive URL-encoded, sometimes *double*-encoded (`%2527`) to slip past a filter that decodes only once.

## Encoding is not encryption

This is worth saying plainly because it trips up real developers. **Encoding has no key.** Anyone can reverse Base64, hex or URL encoding instantly. If a system "protects" passwords or API keys by Base64-encoding them, they aren't protected at all.

| | Needs a secret key? | Purpose |
|---|---|---|
| **Encoding** | No | Make data fit a format |
| **Encryption** | Yes | Keep data confidential |
| **Hashing** | No (one-way) | Fingerprint data, check integrity, store passwords safely |

:::exercise
id: base64-from-scratch
title: Base64 from scratch
--- prompt
Implement `b64encode(data)` that turns `bytes` into a standard Base64 string **without** using the `base64` module. Process 3 bytes at a time: combine them into a 24-bit number, split it into four 6-bit groups, and map each group to the alphabet. Pad with `=` when the last group has fewer than 3 bytes.
--- starter
ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"

def b64encode(data: bytes) -> str:
    out = ""
    # your code here
    return out
--- solution
ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"

def b64encode(data: bytes) -> str:
    out = ""
    for i in range(0, len(data), 3):
        chunk = data[i:i + 3]
        n = int.from_bytes(chunk + b"\x00" * (3 - len(chunk)), "big")
        chars = [ALPHABET[(n >> shift) & 63] for shift in (18, 12, 6, 0)]
        keep = len(chunk) + 1
        out += "".join(chars[:keep]) + "=" * (4 - keep)
    return out
--- tests
import base64
for sample in [b"", b"f", b"fo", b"foo", b"foob", b"fooba", b"foobar", b"CY{shell}", bytes(range(256))]:
    assert b64encode(sample) == base64.b64encode(sample).decode(), f"Wrong encoding for {sample[:12]!r}"
--- hint
For a short final chunk, pad it with zero bytes to make 3, encode all four characters, then keep only `len(chunk) + 1` of them and add `=` for the rest.
:::

:::widget encoding-workbench
{"input": "cG93ZXJzaGVsbCAtbm9wIC13IGhpZGRlbg==", "op": "from-base64"}
:::

:::quiz
Q: How many Base64 characters encode 3 bytes of data?
= 4
E: 24 bits become four 6-bit groups, one character each.

Q: A config file stores a database password as `c3VwZXJzZWNyZXQ=`. Is the password protected?
- Yes, it is encrypted
+ No: it is Base64, which anyone can decode without a key
- Yes, because it is hashed
E: That's Base64 for "supersecret". Encoding is not encryption.

Q: An attack string arrives as `%253Cscript%253E`. What is going on?
- It is encrypted
+ It is double URL-encoded: %25 is %, so one decode gives %3Cscript%3E
- It is Base64
- It is a hash
E: Double encoding tries to sneak past filters that decode once and then check for <script>.

Q: Which alphabet does Base64URL (used in JWTs) use for the characters that standard Base64 writes as + and /?
+ - and _
- . and ~
- % and #
- * and !
E: URL-safe Base64 swaps + and / for - and _ so the text can sit in a URL unescaped.
:::

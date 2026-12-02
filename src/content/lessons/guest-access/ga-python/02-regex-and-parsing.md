---
id: regex-and-parsing
title: Regular Expressions and Parsing
summary: Pull IP addresses, domains and file hashes out of messy text with regular expressions, and know their limits.
minutes: 18
xp: 80
tags: python, regex, iocs, parsing
---

Threat reports, emails, logs and chat messages are full of **indicators of compromise (IOCs)**: IP addresses, domains, file hashes, URLs. Extracting them reliably is a daily task, and **regular expressions** are the standard tool.

## Regex in five minutes

| Pattern | Matches |
|---|---|
| `\d` | a digit |
| `\w` | a letter, digit or underscore |
| `[a-f0-9]` | one hex character |
| `{64}` | exactly 64 of the previous thing |
| `+` / `*` / `?` | one or more / zero or more / optional |
| `\b` | a word boundary |
| `(...)` | a capture group |
| `.` | any character (escape it as `\.` to mean a literal dot) |

In Python, always write patterns as raw strings (`r"..."`) so backslashes reach the regex engine untouched:

```python
import re
re.findall(r"\b\d{1,3}(?:\.\d{1,3}){3}\b", text)   # IPv4-looking strings
re.findall(r"\b[a-fA-F0-9]{64}\b", text)            # SHA-256 hashes
```

## Hashes by length

| Hash | Hex length |
|---|---|
| MD5 | 32 |
| SHA-1 | 40 |
| SHA-256 | 64 |

A 64-character hex string in a threat report is almost certainly a SHA-256. The word boundaries matter: without them, a SHA-256 contains many 32-character runs that look like MD5s.

:::callout warning Regex isn't validation
`\d{1,3}(\.\d{1,3}){3}` happily matches `999.999.999.999`. When it matters, extract with a regex, then validate properly (for example with Python's `ipaddress` module).
:::

:::exercise
id: extract-iocs
title: Extract IOCs from a report
--- prompt
Write `extract_iocs(text)` that returns a dict with three keys, each holding a **sorted list of unique, lower-case** values:

- `"ipv4"`: valid IPv4 addresses (every part 0–255),
- `"sha256"`: 64-character hex hashes,
- `"md5"`: 32-character hex hashes that are standalone (not part of a longer hex string).
--- starter
import re

def extract_iocs(text: str) -> dict:
    pass
--- solution
import re

def extract_iocs(text: str) -> dict:
    ips = set()
    for m in re.findall(r"\b\d{1,3}(?:\.\d{1,3}){3}\b", text):
        if all(0 <= int(p) <= 255 for p in m.split(".")):
            ips.add(m)
    sha = {h.lower() for h in re.findall(r"\b[a-fA-F0-9]{64}\b", text)}
    md5 = {h.lower() for h in re.findall(r"\b[a-fA-F0-9]{32}\b", text)}
    return {"ipv4": sorted(ips), "sha256": sorted(sha), "md5": sorted(md5)}
--- tests
sha = "E3B0C44298FC1C149AFBF4C8996FB92427AE41E4649B934CA495991B7852B855"
report = f"""Beacon to 203.0.113.12 and 203.0.113.12 again; staging at 198.51.100.7.
Bogus 999.10.10.10 is not an IP. Dropper SHA-256: {sha}
Older sample MD5 d41d8cd98f00b204e9800998ecf8427e, version 1.2.3."""
r = extract_iocs(report)
assert r["ipv4"] == ["198.51.100.7", "203.0.113.12"], "Unique, sorted, and reject 999.x.x.x"
assert r["sha256"] == [sha.lower()], "Find the SHA-256 and lower-case it"
assert r["md5"] == ["d41d8cd98f00b204e9800998ecf8427e"], "The MD5 must not be a slice of the SHA-256"
assert extract_iocs("nothing here") == {"ipv4": [], "sha256": [], "md5": []}, "Empty lists when nothing is found"
--- hint
Word boundaries (`\b`) stop a 32-character pattern from matching inside a 64-character hash. Validate each IP part with `int(p) <= 255`.
:::

:::quiz
Q: A threat report lists a 40-character hex string. Which hash is it most likely to be?
- MD5
+ SHA-1
- SHA-256
- SHA-512
E: SHA-1 digests are 160 bits = 40 hex characters.

Q: Why write regex patterns as raw strings (r"...") in Python?
+ So backslashes like \d and \b reach the regex engine unchanged
- Raw strings run faster
- Regex requires bytes
- To make the pattern case-insensitive
E: In a normal string, Python itself interprets some backslash sequences (such as \b, a backspace).

Q: What does the regex `\.` match?
+ A literal dot
- Any character
- A word boundary
- A digit
E: An unescaped dot matches any character; escaping it means a literal dot.
:::

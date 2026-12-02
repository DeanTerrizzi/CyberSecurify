---
id: automating-security-tasks
title: Automating Security Tasks
summary: Hash files, work with JSON from security tools and APIs, and write small automations that save analysts hours.
minutes: 16
xp: 80
tags: python, automation, hashing, json, apis
---

The point of scripting isn't to look clever. It's to make the boring, repetitive parts of the job fast and reliable, so humans spend their time on judgement. Almost every security tool speaks **JSON** and exposes an **API**, which makes Python the glue.

## Hashing files

A file's hash is its fingerprint. Analysts hash suspicious files to look them up in threat intelligence, and responders hash evidence to prove it hasn't changed.

```python
import hashlib

def sha256_file(path: str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()
```

Reading in chunks keeps memory flat even for multi-gigabyte disk images.

## JSON and APIs

Security tools return results like this:

```json
{"alert_id": 9182, "host": "fin-ws-042", "severity": "high",
 "indicators": [{"type": "sha256", "value": "e3b0c442…"}]}
```

`json.loads()` turns that text into dicts and lists. Real APIs need an API key (store it in an environment variable or a secrets manager, never in your script), and you must respect rate limits. In this app, lessons use data embedded in the exercise rather than calling real services.

## A typical automation: enrichment

Analysts waste hours copying hashes from alerts into lookup tools. A short script can take every alert, look each hash up against threat intelligence, and add the answer before a human ever sees the alert. That's **enrichment**, and it's the bread and butter of SOAR platforms you'll meet later.

:::exercise
id: flag-known-bad
title: Match files against known-bad hashes
--- prompt
`files` maps file names to their contents (as bytes). `bad_hashes` is a set of lower-case SHA-256 hashes from a threat-intelligence feed. Write `flag_known_bad(files, bad_hashes)` that returns a sorted list of the names of files whose SHA-256 is in the set. Hashes in the feed might be upper case: compare case-insensitively.
--- starter
import hashlib

def flag_known_bad(files: dict, bad_hashes: set) -> list:
    pass
--- solution
import hashlib

def flag_known_bad(files: dict, bad_hashes: set) -> list:
    bad = {h.lower() for h in bad_hashes}
    return sorted(name for name, data in files.items() if hashlib.sha256(data).hexdigest() in bad)
--- tests
import hashlib
files = {"invoice.pdf.exe": b"MZ evil payload", "notes.txt": b"meeting at 10", "update.dll": b"MZ another payload"}
bad = {hashlib.sha256(b"MZ evil payload").hexdigest().upper(), hashlib.sha256(b"MZ another payload").hexdigest()}
assert flag_known_bad(files, bad) == ["invoice.pdf.exe", "update.dll"], "Both malicious files, sorted by name"
assert flag_known_bad(files, set()) == [], "An empty feed flags nothing"
assert flag_known_bad({}, bad) == [], "No files, no flags"
--- hint
Normalise the feed to lower case once, then compare each file's `hashlib.sha256(data).hexdigest()`.
:::

:::callout tip Automate the toil, not the judgement
Good automations gather evidence and do the obvious; they don't silently close alerts they don't understand. The same principle applies to AI tools in the SOC: let them draft, and keep a human accountable for the decision.
:::

:::quiz
Q: Why read a file in chunks when hashing it?
+ So memory use stays small even for very large files
- Because hashlib requires chunks
- To make the hash different
- To encrypt the file
E: update() lets you feed data incrementally; the hash is identical to hashing it all at once.

Q: Where should an API key used by your script live?
- Hard-coded at the top of the script
+ In an environment variable or a secrets manager
- In a comment
- In the script's file name
E: Hard-coded keys end up in source control and logs. Load secrets at runtime instead.

Q: What is "enrichment" in a SOC?
+ Automatically adding context, such as threat-intel lookups, to alerts before analysts review them
- Encrypting alerts
- Deleting duplicate alerts
- Writing new detection rules
E: Enrichment saves analysts from copying indicators into lookup tools by hand.
:::

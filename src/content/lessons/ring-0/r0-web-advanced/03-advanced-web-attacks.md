---
id: advanced-web-attacks
title: Advanced Web Attacks
summary: Insecure deserialisation, request smuggling, cache poisoning, prototype pollution, race conditions, XXE and path traversal, where top bug bounty findings come from.
minutes: 23
xp: 150
tags: deserialization, request smuggling, race conditions, xxe, path traversal, web security
---

Beyond the classics, a set of subtler vulnerability classes accounts for many of the most valuable web findings. They often arise where components disagree: two servers parsing the same request differently, a cache and an application with different ideas of what a URL means, or two requests racing for the same resource.

## Insecure deserialisation

Turning bytes back into objects can run code if the format allows arbitrary types. Java's native serialisation (with "gadget chains" in common libraries, exploited widely since 2015), Python's `pickle`, PHP's `unserialize` and .NET's `BinaryFormatter` (removed from .NET 9) have all led to remote code execution. **Log4Shell** (2021) was a cousin: a logged string triggered a JNDI lookup that loaded remote code. Fix: never deserialise untrusted data with type-flexible formats; use simple data formats (JSON) with schema validation.

## HTTP request smuggling

When a front-end proxy and a back-end server disagree about where one request ends (`Content-Length` versus `Transfer-Encoding: chunked`, or HTTP/2-to-HTTP/1 translation), an attacker can hide a second request inside the first. It gets prepended to someone else's request, enabling hijacked sessions, cache poisoning and bypassed security controls. Researchers such as James Kettle revived the class from 2019 onwards with devastating results.

## Cache attacks

- **Web cache poisoning**: unkeyed inputs (headers the cache ignores but the application uses) let an attacker get a malicious response cached and served to everyone.
- **Web cache deception**: tricking a cache into storing a victim's private page by making its URL look like a static file (`/account/settings/x.css`).

## Prototype pollution

In JavaScript, merging attacker-controlled JSON into objects can set properties on `Object.prototype` (through keys such as `__proto__`), changing the behaviour of every object in the application, from bypassed checks to remote code execution on Node.js servers.

## Race conditions

Two requests processed at the same moment can both pass a check before either updates the state: redeeming a gift card twice, exceeding a withdrawal limit, bypassing rate limits. Techniques such as the "single-packet attack" make precise races reliable over the internet. Fixes are atomic operations, database constraints and locks, not more checks.

## XXE and path traversal

- **XML external entities (XXE)**: XML parsers that resolve external entities can read local files or make server-side requests. Disable DTDs and external entities.
- **Path traversal**: `../` sequences escape the intended directory. **Zip slip** is the archive version: entries named `../../etc/cron.d/x` write files outside the extraction folder.

:::exercise
id: zip-slip
title: Stop zip slip
--- prompt
Write `safe_members(names, dest)` that takes archive entry names and an absolute destination directory, and returns `(safe, rejected)`: two lists (in input order) of the entry names that would extract **inside** `dest` and those that wouldn't. Treat backslashes as separators, reject absolute paths (starting with `/` or a Windows drive like `C:`), and reject anything whose normalised path (`posixpath.normpath(posixpath.join(dest, name))`) isn't `dest` itself or under `dest + "/"`.
--- starter
import posixpath

def safe_members(names: list, dest: str) -> tuple:
    pass
--- solution
import posixpath, re

def safe_members(names: list, dest: str) -> tuple:
    base = posixpath.normpath(dest)
    safe, rejected = [], []
    for name in names:
        n = name.replace("\\", "/")
        if n.startswith("/") or re.match(r"^[A-Za-z]:", n):
            rejected.append(name)
            continue
        target = posixpath.normpath(posixpath.join(base, n))
        if target == base or target.startswith(base + "/"):
            safe.append(name)
        else:
            rejected.append(name)
    return safe, rejected
--- tests
names = ["report/q4.pdf", "images/../notes.txt", "uploads-evil/x", "../../etc/cron.d/evil", "/etc/passwd", "..\\..\\Windows\\System32\\evil.dll", "C:\\evil.exe", "a/b/../../../outside.txt", "../uploads-evil/x"]
safe, rejected = safe_members(names, "/srv/uploads")
assert safe == ["report/q4.pdf", "images/../notes.txt", "uploads-evil/x"], "Normal paths, and harmless .. that stays inside, are fine"
assert rejected == ["../../etc/cron.d/evil", "/etc/passwd", "..\\..\\Windows\\System32\\evil.dll", "C:\\evil.exe", "a/b/../../../outside.txt", "../uploads-evil/x"], "Traversal, absolute paths and drive letters are rejected"
assert safe_members(["../uploads-evil/x"], "/srv/uploads")[1] == ["../uploads-evil/x"], "A sibling folder sharing the prefix is outside: compare with a trailing slash"
--- hint
Normalise the joined path and compare it with the destination plus a trailing `/`, so that `/srv/uploads-evil` doesn't count as inside `/srv/uploads`.
:::

:::quiz
Q: What is the root cause of HTTP request smuggling?
+ A front-end and back-end server disagree about where one request ends and the next begins
- Weak TLS ciphers
- Missing CSRF tokens
- Unencrypted cookies
E: Parsing differentials between components are the core of many advanced web bugs.

Q: Two simultaneous requests both redeem the same single-use voucher. What's the right fix?
+ Make the check and update atomic (a database constraint, transaction or lock)
- Add a second check before the first
- Ask users not to click twice
- Use HTTPS
E: Race conditions are fixed by atomicity, not by more checks.

Q: Why is deserialising untrusted data with Java's native serialisation or Python's pickle dangerous?
+ The data can instantiate arbitrary types whose methods run during deserialisation, leading to code execution
- It's slow
- It uses too much memory
- It only works on Linux
E: Prefer plain data formats with schema validation.
:::

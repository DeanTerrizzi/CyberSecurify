---
id: python-quickstart
title: Python Quickstart for Security
summary: The Python you need for security work: strings versus bytes, lists, dicts and sets, functions, and a first real task.
minutes: 18
xp: 80
tags: python, scripting, basics
---

Security teams drown in data: millions of log lines, thousands of alerts, lists of indicators from threat feeds. Python is the most common way to cut through it, and most security job postings now ask for it. You don't need to be a software engineer, but you do need to be comfortable writing small, correct scripts.

## The essentials in one screen

```python
ip = "203.0.113.7"              # a string
port = 22                       # an int
ports = [22, 80, 443]           # a list (ordered, can repeat)
seen = {"10.0.0.5", "10.0.0.9"} # a set (unordered, unique, fast membership)
owner = {"web01": "alice"}      # a dict (key -> value)

for p in ports:
    if p < 1024:
        print(f"{ip}:{p} is a well-known port")

def is_internal(ip: str) -> bool:
    return ip.startswith("10.")
```

Sets are underrated: `if ip in blocklist` on a set is instant even with a million entries.

## Strings versus bytes

This distinction catches people out constantly in security work. A **str** is text; **bytes** are raw byte values. Network data, file contents, hashes and encryption all work on bytes.

```python
"café".encode("utf-8")      # b'caf\xc3\xa9'  (text -> bytes)
b'caf\xc3\xa9'.decode()     # 'café'          (bytes -> text)
bytes.fromhex("4d5a")       # b'MZ'
b"MZ".hex()                 # '4d5a'
```

## Defanging indicators

Analysts share malicious URLs and domains in reports and chats. To stop anyone clicking them by accident, they **defang** them: `http` becomes `hxxp`, and dots become `[.]`. Tools then **refang** them before use.

:::exercise
id: refang
title: Defang and refang indicators
--- prompt
Write `defang(s)` that replaces `http` with `hxxp` (keeping `https` as `hxxps`) and every `.` with `[.]`, and `refang(s)` that reverses it. `refang` should also accept `(.)` and `{.}` as dots, because different teams write them differently.
--- starter
def defang(s: str) -> str:
    pass

def refang(s: str) -> str:
    pass
--- solution
def defang(s: str) -> str:
    return s.replace("http", "hxxp").replace(".", "[.]")

def refang(s: str) -> str:
    for dot in ("[.]", "(.)", "{.}"):
        s = s.replace(dot, ".")
    return s.replace("hxxp", "http")
--- tests
assert defang("http://evil.example/a.php") == "hxxp://evil[.]example/a[.]php", "Defang the scheme and every dot"
assert defang("https://login.example") == "hxxps://login[.]example", "https becomes hxxps"
assert refang("hxxps://login[.]example") == "https://login.example", "Refang reverses it"
assert refang("evil(.)example{.}net") == "evil.example.net", "Accept (.) and {.} too"
assert refang(defang("http://a.b.c/x.y")) == "http://a.b.c/x.y", "Refang should undo defang"
assert defang("10.0.0.1") == "10[.]0[.]0[.]1", "Works on IP addresses too"
--- hint
`str.replace` does all the work. In `refang`, handle every dot style before turning `hxxp` back into `http`.
:::

:::widget python-sandbox
:::

:::quiz
Q: Which type gives the fastest membership test for a blocklist of a million IP addresses?
- list
+ set
- string
- tuple
E: Sets (and dicts) use hashing, so `in` checks are effectively constant time.

Q: What does `b"MZ".hex()` return?
+ '4d5a'
- 'MZ'
- '0x4d5a'
- b'4d5a'
E: .hex() turns bytes into a lowercase hex string.

Q: Why do analysts defang URLs in reports?
+ So nobody clicks or auto-links a malicious address by accident
- To encrypt them
- To make them shorter
- Because email can't carry dots
E: hxxp and [.] keep links inert until a tool deliberately refangs them.
:::

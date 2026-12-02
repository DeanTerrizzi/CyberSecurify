---
topic: coding
---

:::problem
id: code-top-offenders
title: Top brute-force sources
difficulty: 1
tags: logs, parsing
--- prompt
Write `top_offenders(lines, n)` for OpenSSH `auth.log` lines. Count `Failed password` lines per source IP (the address after `from `) and return the `n` IPs with the most failures as `(ip, count)` tuples, most first, ties broken by IP.
--- starter
import re
from collections import Counter

def top_offenders(lines: list, n: int) -> list:
    pass
--- tests
log = [
    "Dec  1 03:12:01 web01 sshd[811]: Failed password for root from 203.0.113.45 port 51122 ssh2",
    "Dec  1 03:12:03 web01 sshd[811]: Failed password for invalid user admin from 203.0.113.45 port 51130 ssh2",
    "Dec  1 03:12:09 web01 sshd[812]: Failed password for deploy from 198.51.100.8 port 40022 ssh2",
    "Dec  1 03:13:00 web01 sshd[813]: Accepted password for deploy from 10.0.0.23 port 50211 ssh2",
    "Dec  1 03:14:41 web01 sshd[814]: Failed password for root from 192.0.2.10 port 33333 ssh2",
    "Dec  1 03:14:45 web01 sshd[814]: Failed password for root from 192.0.2.10 port 33334 ssh2",
    "Dec  1 03:15:00 web01 CRON[900]: pam_unix(cron:session): session opened for user root",
]
assert top_offenders(log, 2) == [("192.0.2.10", 2), ("203.0.113.45", 2)], "Ties broken by IP"
assert top_offenders(log, 5) == [("192.0.2.10", 2), ("203.0.113.45", 2), ("198.51.100.8", 1)], "Only failures count"
--- reference
import re
from collections import Counter

def top_offenders(lines: list, n: int) -> list:
    counts = Counter()
    for line in lines:
        if "Failed password" in line:
            m = re.search(r"from (\d{1,3}(?:\.\d{1,3}){3})", line)
            if m:
                counts[m.group(1)] += 1
    return sorted(counts.items(), key=lambda kv: (-kv[1], kv[0]))[:n]
--- hint
Use `re.search(r"from (\d{1,3}(?:\.\d{1,3}){3})", line)` on failure lines, count with `Counter`, and sort by `(-count, ip)`.
--- solution
Filter to failure lines, extract the IP after `from`, count, then sort by descending count and ascending IP. In a real SOC you'd also group by user and time window, and check whether the same IP later logged in successfully.
:::

:::problem
id: code-defang
title: Defang indicators
difficulty: 1
tags: threat intelligence, strings
--- prompt
Write `defang(text)` that makes indicators safe to share: replace `http` with `hxxp` at the start of URLs (`http://` and `https://`), and replace every `.` in IPv4 addresses and in URL hostnames with `[.]`. Leave other text unchanged. (Treat a URL as running up to the next whitespace; only its host part is defanged.)
--- starter
import re

def defang(text: str) -> str:
    pass
--- tests
assert defang("C2 at 203.0.113.12 and https://cdn-update.example/gate.php?v=1.2") == "C2 at 203[.]0[.]113[.]12 and hxxps://cdn-update[.]example/gate.php?v=1.2", "Only hosts and IPs are defanged"
assert defang("see http://198.51.100.7:8080/x.ps1 now.") == "see hxxp://198[.]51[.]100[.]7:8080/x.ps1 now.", "IP hosts with ports"
assert defang("Version 1.2 released.") == "Version 1.2 released.", "Ordinary dotted text is untouched"
--- reference
import re

def _url(m):
    scheme, host, rest = m.group(1), m.group(2), m.group(3)
    return scheme.replace("http", "hxxp", 1) + "://" + host.replace(".", "[.]") + rest

def defang(text: str) -> str:
    text = re.sub(r"\b(https?)://([^/\s:]+)(\S*)", _url, text)
    return re.sub(r"(?<![\w.\[])(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})(?![\w.]*\])(?!\d)", r"\1[.]\2[.]\3[.]\4", text)
--- hint
Handle URLs first with a regex that captures the scheme, the host and the rest; then defang bare IPv4 addresses, taking care not to touch ones already inside a defanged URL.
--- solution
Process URLs first (scheme → hxxp, dots in the host → `[.]`), then bare IPv4 addresses. Defanging stops accidental clicks and automatic link previews when indicators are shared in tickets and chat.
:::

:::problem
id: code-luhn
title: Card number detection
difficulty: 2
tags: dlp, validation
--- prompt
Data loss prevention tools find card numbers with a pattern **and** the Luhn checksum. Write `luhn_ok(number)` (digits only, any length ≥ 2) and `find_cards(text)` returning every 13–19 digit run (spaces or dashes allowed between digits) whose digits pass Luhn, as digit-only strings in order of appearance.
--- starter
import re

def luhn_ok(number: str) -> bool:
    pass

def find_cards(text: str) -> list:
    pass
--- tests
assert luhn_ok("4111111111111111") and luhn_ok("79927398713"), "Known valid numbers"
assert not luhn_ok("4111111111111112") and not luhn_ok("79927398710")
text = "Order 12345678 paid with 4111 1111 1111 1111; refund card 5500-0000-0000-0004. Ref 1234567890123456 is not a card."
assert find_cards(text) == ["4111111111111111", "5500000000000004"], "Only Luhn-valid 13-19 digit runs"
--- reference
import re

def luhn_ok(number: str) -> bool:
    total = 0
    for i, ch in enumerate(reversed(number)):
        d = int(ch)
        if i % 2 == 1:
            d *= 2
            if d > 9:
                d -= 9
        total += d
    return total % 10 == 0

def find_cards(text: str) -> list:
    out = []
    for m in re.finditer(r"(?<!\d)\d(?:[ -]?\d){12,18}(?!\d)", text):
        digits = re.sub(r"[ -]", "", m.group())
        if 13 <= len(digits) <= 19 and luhn_ok(digits):
            out.append(digits)
    return out
--- hint
Luhn: from the right, double every second digit, subtract 9 from any result above 9, and check the sum is divisible by 10. For finding, match a digit followed by 12–18 more digits, each optionally preceded by a space or dash.
--- solution
The Luhn check catches most typos and filters out random digit strings, cutting DLP false positives. Real tools also check issuer prefixes and context words.
:::

:::problem
id: code-xor-crypt
title: Repeating-key XOR
difficulty: 1
tags: xor, malware
--- prompt
Malware often hides strings with a repeating-key XOR. Write `xor(data, key)` returning `data` XORed with `key` repeated to its length (both bytes).
--- starter
def xor(data: bytes, key: bytes) -> bytes:
    pass
--- tests
ct = xor(b"https://cdn-update.example/gate.php", b"lkd")
assert ct != b"https://cdn-update.example/gate.php"
assert xor(ct, b"lkd") == b"https://cdn-update.example/gate.php", "XOR is its own inverse"
assert xor(b"\x00\x00\x00\x00", b"AB") == b"ABAB", "Zero bytes reveal the key"
assert xor(b"", b"k") == b""
--- reference
def xor(data: bytes, key: bytes) -> bytes:
    return bytes(b ^ key[i % len(key)] for i, b in enumerate(data))
--- hint
Use `key[i % len(key)]` for position `i`.
--- solution
Repeating-key XOR is trivial to reverse once the key is known, and runs of zero bytes in the plaintext leak the key directly, a common way analysts recover it.
:::

:::problem
id: code-jwt-inspect
title: Inspect a JWT
difficulty: 2
tags: jwt, base64url
--- prompt
Write `inspect(token)` that decodes a JWT **without verifying it** and returns `(header, payload, warnings)`: the two JSON objects and a sorted list containing `"alg-none"` if the algorithm is `none` (any case), `"no-exp"` if there's no `exp` claim, and `"long-lived"` if `exp - iat` is more than 86,400 seconds. Remember base64url padding.
--- starter
import base64, json

def inspect(token: str) -> tuple:
    pass
--- tests
import base64, json
def b64(obj):
    return base64.urlsafe_b64encode(json.dumps(obj).encode()).decode().rstrip("=")
t1 = b64({"alg": "HS256", "typ": "JWT"}) + "." + b64({"sub": "pat", "iat": 1796118000, "exp": 1796121600}) + ".sig"
h, p, w = inspect(t1)
assert h["alg"] == "HS256" and p["sub"] == "pat" and w == [], "A short-lived HS256 token"
t2 = b64({"alg": "None"}) + "." + b64({"sub": "admin", "iat": 1796118000}) + "."
assert inspect(t2)[2] == ["alg-none", "no-exp"]
t3 = b64({"alg": "RS256"}) + "." + b64({"sub": "svc", "iat": 0, "exp": 31536000}) + ".x"
assert inspect(t3)[2] == ["long-lived"]
--- reference
import base64, json

def _part(s: str) -> dict:
    return json.loads(base64.urlsafe_b64decode(s + "=" * (-len(s) % 4)))

def inspect(token: str) -> tuple:
    h64, p64, _ = token.split(".")
    header, payload = _part(h64), _part(p64)
    warnings = []
    if str(header.get("alg", "")).lower() == "none":
        warnings.append("alg-none")
    if "exp" not in payload:
        warnings.append("no-exp")
    elif "iat" in payload and payload["exp"] - payload["iat"] > 86400:
        warnings.append("long-lived")
    return header, payload, sorted(warnings)
--- hint
Add `=` padding until the length is a multiple of 4 (`"=" * (-len(s) % 4)`) before `base64.urlsafe_b64decode`.
--- solution
Decoding is not verifying: anyone can read a JWT's claims. Inspection like this is useful in reviews and investigations to spot unsigned tokens and long lifetimes.
:::

:::problem
id: code-cidr-merge
title: Merge blocklists
difficulty: 2
tags: networking, ipaddress
--- prompt
Write `merge(cidrs)` that combines overlapping and adjacent IPv4 networks into the smallest equivalent sorted list of CIDR strings (the input may contain single IPs and non-normalised networks like `10.0.0.5/24`).
--- starter
import ipaddress

def merge(cidrs: list) -> list:
    pass
--- tests
assert merge(["10.0.0.0/25", "10.0.0.128/25", "10.0.1.0/24"]) == ["10.0.0.0/23"], "Adjacent networks merge"
assert merge(["203.0.113.7", "203.0.113.0/24", "198.51.100.0/24"]) == ["198.51.100.0/24", "203.0.113.0/24"], "Contained IPs disappear"
assert merge(["10.0.0.5/24"]) == ["10.0.0.0/24"], "Non-normalised input is accepted"
--- reference
import ipaddress

def merge(cidrs: list) -> list:
    nets = [ipaddress.ip_network(c, strict=False) for c in cidrs]
    return [str(n) for n in ipaddress.collapse_addresses(nets)]
--- hint
`ipaddress.ip_network(c, strict=False)` parses each entry; `ipaddress.collapse_addresses` merges them.
--- solution
Collapsing keeps firewall and blocklist rules small and fast, and makes reviews easier. The standard library's `collapse_addresses` does the hard part.
:::

:::problem
id: code-password-check
title: A modern password check
difficulty: 2
tags: passwords, nist
--- prompt
Write `check_password(pw, username, breached)` returning a sorted list of problems, following modern guidance (length and blocklists, not composition rules): `"too-short"` if under 12 characters, `"too-long"` if over 64, `"breached"` if it's in the `breached` set (case-insensitive), `"contains-username"` if the username appears in it (case-insensitive), and `"repetitive"` if one character makes up more than half of it.
--- starter
def check_password(pw: str, username: str, breached: set) -> list:
    pass
--- tests
breached = {"password123", "letmein!!!!", "qwertyuiop12"}
assert check_password("correct horse battery staple", "pat", breached) == []
assert check_password("Password123", "pat", breached) == ["breached", "too-short"]
assert check_password("pat-summer-2026", "Pat", breached) == ["contains-username"]
assert check_password("aaaaaaaaaaaab", "sam", breached) == ["repetitive"]
assert check_password("x" * 70, "sam", breached) == ["repetitive", "too-long"]
--- reference
from collections import Counter

def check_password(pw: str, username: str, breached: set) -> list:
    problems = []
    if len(pw) < 12:
        problems.append("too-short")
    if len(pw) > 64:
        problems.append("too-long")
    if pw.lower() in {b.lower() for b in breached}:
        problems.append("breached")
    if username and username.lower() in pw.lower():
        problems.append("contains-username")
    if pw and Counter(pw).most_common(1)[0][1] > len(pw) / 2:
        problems.append("repetitive")
    return sorted(problems)
--- hint
`Counter(pw).most_common(1)[0][1]` gives the count of the most common character.
--- solution
NIST's guidance favours length, breached-password blocklists and banning context-specific words over complexity rules, which push users towards predictable patterns.
:::

:::problem
id: code-smuggling-check
title: Spot request smuggling
difficulty: 3
tags: http, request smuggling
--- prompt
Write `parse_request(raw)` that parses a raw HTTP/1.1 request (lines separated by `\r\n`, a blank line before the body) into `(method, path, headers)` with **lower-cased** header names mapping to lists of values, and `smuggling_risks(headers)` returning a sorted list of risks: `"cl-and-te"` if both `content-length` and `transfer-encoding` are present, `"duplicate-cl"` if there's more than one `content-length` value, and `"odd-te"` if any `transfer-encoding` value isn't exactly `chunked` after trimming and lower-casing.
--- starter
def parse_request(raw: str) -> tuple:
    pass

def smuggling_risks(headers: dict) -> list:
    pass
--- tests
raw = "POST /api/upload HTTP/1.1\r\nHost: app.larkspur.example\r\nContent-Length: 13\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\nSMUGGLED"
method, path, headers = parse_request(raw)
assert method == "POST" and path == "/api/upload" and headers["host"] == ["app.larkspur.example"]
assert smuggling_risks(headers) == ["cl-and-te"]
raw2 = "POST / HTTP/1.1\r\nHost: x\r\nContent-Length: 5\r\ncontent-length: 40\r\nTransfer-Encoding : xchunked\r\n\r\nhello"
assert smuggling_risks(parse_request(raw2)[2]) == ["cl-and-te", "duplicate-cl", "odd-te"], "Case and spacing tricks"
assert smuggling_risks(parse_request("GET / HTTP/1.1\r\nHost: x\r\n\r\n")[2]) == []
--- reference
def parse_request(raw: str) -> tuple:
    head = raw.split("\r\n\r\n", 1)[0]
    lines = head.split("\r\n")
    method, path, _ = lines[0].split(" ", 2)
    headers = {}
    for line in lines[1:]:
        if ":" in line:
            name, value = line.split(":", 1)
            headers.setdefault(name.strip().lower(), []).append(value.strip())
    return method, path, headers

def smuggling_risks(headers: dict) -> list:
    risks = []
    if "content-length" in headers and "transfer-encoding" in headers:
        risks.append("cl-and-te")
    if len(headers.get("content-length", [])) > 1:
        risks.append("duplicate-cl")
    if any(v.strip().lower() != "chunked" for v in headers.get("transfer-encoding", [])):
        risks.append("odd-te")
    return sorted(risks)
--- hint
Split headers from the body at the first `\r\n\r\n`. Strip whitespace around header names too: `Transfer-Encoding : chunked` is a classic obfuscation.
--- solution
Request smuggling exploits disagreements between servers about where a request ends. Normalising and rejecting ambiguous requests (both length headers, duplicates, odd encodings) at the front end removes the ambiguity.
:::

:::problem
id: code-impossible-travel
title: Impossible travel
difficulty: 3
tags: identity, detection, geo
--- prompt
Write `impossible_travel(logins, max_kmh)`. Each login is `(user, t, lat, lon)` with `t` in seconds; logins are in time order. For each user, compare each login with that user's previous one: compute the great-circle distance (haversine, Earth radius 6,371 km) and the implied speed; return `(user, t)` for every login where the speed exceeds `max_kmh`. Two logins at the same time and different places count as impossible.
--- starter
import math

def impossible_travel(logins: list, max_kmh: float) -> list:
    pass
--- tests
logins = [
    ("pat", 0, 51.5074, -0.1278),
    ("sam", 100, 40.7128, -74.0060),
    ("pat", 3600, 48.8566, 2.3522),
    ("pat", 6000, 1.3521, 103.8198),
    ("sam", 200, 40.7128, -74.0060),
    ("sam", 200, 34.0522, -118.2437),
]
assert impossible_travel(logins, 900) == [("pat", 6000), ("sam", 200)], "London to Paris in an hour is fine; Paris to Singapore in 40 minutes isn't"
--- reference
import math

def _km(a, b):
    lat1, lon1, lat2, lon2 = map(math.radians, (a[0], a[1], b[0], b[1]))
    h = math.sin((lat2 - lat1) / 2) ** 2 + math.cos(lat1) * math.cos(lat2) * math.sin((lon2 - lon1) / 2) ** 2
    return 2 * 6371 * math.asin(math.sqrt(h))

def impossible_travel(logins: list, max_kmh: float) -> list:
    last = {}
    out = []
    for user, t, lat, lon in logins:
        if user in last:
            pt, plat, plon = last[user]
            dist = _km((plat, plon), (lat, lon))
            hours = (t - pt) / 3600
            if dist > 0 and (hours <= 0 or dist / hours > max_kmh):
                out.append((user, t))
        last[user] = (t, lat, lon)
    return out
--- hint
Haversine: $h = \sin^2(\Delta\varphi/2) + \cos\varphi_1\cos\varphi_2\sin^2(\Delta\lambda/2)$ and distance $= 2R\arcsin\sqrt{h}$. Guard against zero elapsed time.
--- solution
Track each user's previous login, compute the haversine distance and implied speed, and flag anything faster than a plane. In practice, VPN exits and cloud proxies cause false positives, so enrich with network ownership before alerting.
:::

:::problem
id: code-entropy-domains
title: Random-looking domains
difficulty: 2
tags: dga, entropy, dns
--- prompt
Write `entropy(s)` (Shannon entropy in bits per character) and `suspicious_domains(domains, min_entropy, min_len)` returning the domains (in input order) whose **first label** has at least `min_len` characters and entropy of at least `min_entropy`.
--- starter
import math
from collections import Counter

def entropy(s: str) -> float:
    pass

def suspicious_domains(domains: list, min_entropy: float, min_len: int) -> list:
    pass
--- tests
assert entropy("aaaa") == 0.0
assert abs(entropy("ab") - 1.0) < 1e-9
assert abs(entropy("abcd") - 2.0) < 1e-9
doms = ["mail.larkspur.example", "xk2j9qv7m4tzp1.example", "www.example.org", "q8h3v9xw2kd7rt5y.example", "accounts.larkspur.example"]
assert suspicious_domains(doms, 3.5, 12) == ["xk2j9qv7m4tzp1.example", "q8h3v9xw2kd7rt5y.example"]
--- reference
import math
from collections import Counter

def entropy(s: str) -> float:
    if not s:
        return 0.0
    n = len(s)
    return -sum((c / n) * math.log2(c / n) for c in Counter(s).values()) + 0.0

def suspicious_domains(domains: list, min_entropy: float, min_len: int) -> list:
    out = []
    for d in domains:
        label = d.split(".")[0]
        if len(label) >= min_len and entropy(label) >= min_entropy:
            out.append(d)
    return out
--- hint
Entropy is $-\sum p \log_2 p$ over character frequencies. Adding `0.0` avoids returning `-0.0` for single-character strings.
--- solution
Algorithmically generated domains tend to be long and random-looking. Entropy is a cheap first filter; real DGA detection adds n-gram models, domain age and query patterns, because some legitimate names (CDNs, tracking) look random too.
:::

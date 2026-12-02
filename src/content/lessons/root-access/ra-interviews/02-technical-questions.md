---
id: technical-questions
title: Classic Technical Questions
summary: The questions that come up again and again (from "what happens when you type a URL" to XSS versus CSRF and investigating a suspicious login), frameworks for answering them, and a rate limiter to code.
minutes: 20
xp: 100
tags: careers, interviews, fundamentals, coding, rate limiting
---

Some questions appear in security interviews so often that they deserve rehearsed, structured answers. The goal isn't to memorise scripts; it's to have a clear map you can walk an interviewer through, going deeper wherever they steer.

## "What happens when you type a URL and press Enter?"

Walk the layers, and mention security at each step:

1. **URL parsing** and the browser's HSTS list (should this be HTTPS only?).
2. **DNS resolution**: cache, resolver, recursive lookup (DNS spoofing; DNSSEC; DNS over HTTPS).
3. **TCP connection**: the three-way handshake.
4. **TLS handshake**: key exchange, certificate validation, forward secrecy.
5. **HTTP request**: method, headers, cookies (Secure, HttpOnly, SameSite).
6. **Server side**: load balancer, WAF, application, database (injection, access control).
7. **Response and rendering**: HTML, scripts, Content-Security-Policy, same-origin policy.

## Questions to have ready

| Question | Key points |
|---|---|
| Hashing vs encryption vs encoding | One-way vs reversible with a key vs reversible without one; examples of each |
| XSS vs CSRF | Attacker's script runs in your origin vs your browser sends a request you didn't intend; different defences |
| How does TLS protect traffic? | Authentication via certificates, key exchange, symmetric encryption, integrity, forward secrecy |
| IDS vs IPS | Detects and alerts vs sits inline and blocks |
| What's SSRF and why does it matter in the cloud? | Server makes requests for the attacker; metadata credentials |
| Explain Kerberoasting | Any user can request service tickets; offline cracking of service account passwords; defences |
| A user's account logged in from two countries an hour apart. What do you do? | Verify impossible travel (VPN?), check MFA events, sessions, mailbox rules, recent changes; contain if suspicious |
| How would you secure a storage bucket? | Block public access, least-privilege policies, encryption, logging, versioning, monitoring |
| What's least privilege, and why is it hard? | Definition, then the real difficulty: knowing what access is needed, and permissions creep |

Answer pattern: **define it simply, explain how it works, give an example, then the defences or trade-offs.**

## Coding questions

Security coding rounds favour practical tasks: parse a log and find the top offenders, write a regex for an indicator, decode a payload, implement a rate limiter or a simple scanner, or review code for bugs. Write clear, correct code first; optimise only if asked.

:::exercise
id: rate-limiter
title: Implement a token-bucket rate limiter
--- prompt
A common interview task. Implement `TokenBucket(capacity, refill_per_sec)` with a method `allow(now)` (time in seconds, non-decreasing). The bucket starts **full**. On each call, first add `(now - last_call_time) * refill_per_sec` tokens (never exceeding `capacity`; nothing to add on the first call), then, if at least one token is available, spend one and return `True`; otherwise return `False`.
--- starter
class TokenBucket:
    def __init__(self, capacity: int, refill_per_sec: float):
        pass

    def allow(self, now: float) -> bool:
        pass
--- solution
class TokenBucket:
    def __init__(self, capacity: int, refill_per_sec: float):
        self.capacity = capacity
        self.rate = refill_per_sec
        self.tokens = float(capacity)
        self.last = None

    def allow(self, now: float) -> bool:
        if self.last is not None:
            self.tokens = min(self.capacity, self.tokens + (now - self.last) * self.rate)
        self.last = now
        if self.tokens >= 1:
            self.tokens -= 1
            return True
        return False
--- tests
b = TokenBucket(5, 1.0)
assert [b.allow(0.0) for _ in range(6)] == [True] * 5 + [False], "A burst of 5, then blocked"
assert b.allow(1.0) is True and b.allow(1.0) is False, "One token per second refills"
assert b.allow(1.5) is False, "Half a token isn't enough"
assert b.allow(2.0) is True
assert [b.allow(100.0) for _ in range(6)] == [True] * 5 + [False], "The bucket never holds more than its capacity"
slow = TokenBucket(1, 0.1)
assert slow.allow(0) and not slow.allow(5) and slow.allow(10), "One request per ten seconds"
--- hint
Store the token count as a float and the time of the last call. Refill on each call based on the elapsed time, capped at capacity.
:::

:::quiz
Q: What's the clearest one-line distinction between XSS and CSRF?
+ XSS runs the attacker's script inside your site; CSRF makes the victim's browser send an unwanted request to your site
- They're the same attack
- XSS steals passwords; CSRF steals cookies
- XSS needs a server bug; CSRF needs a database bug
E: Different mechanisms, so different defences.

Q: What's a good structure for answering a "what is X" interview question?
+ Define it simply, explain how it works, give an example, then defences or trade-offs
- Recite the RFC number
- List every tool related to it
- Answer only yes or no
E: Structure shows understanding, and lets the interviewer steer deeper.

Q: In the "type a URL" question, where does certificate validation happen?
+ During the TLS handshake, before any HTTP data is sent
- During DNS resolution
- After the page renders
- In the TCP handshake
E: The browser checks the chain, dates and hostname in the handshake.
:::

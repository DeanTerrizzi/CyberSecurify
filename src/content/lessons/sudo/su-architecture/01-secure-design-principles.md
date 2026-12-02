---
id: secure-design-principles
title: Secure Design Principles
summary: The classic Saltzer and Schroeder principles and their modern descendants (defence in depth, secure defaults, failing closed), with real examples of each being broken.
minutes: 16
xp: 100
tags: architecture, design principles, least privilege, defense in depth, fail closed
---

In 1975, Jerome Saltzer and Michael Schroeder published eight design principles for protecting information in computer systems. Half a century later they still explain a remarkable share of breaches, usually as the principle somebody skipped.

## The classic principles

| Principle | Meaning | Broken when… |
|---|---|---|
| **Economy of mechanism** | Keep security designs small and simple enough to verify | A sprawling custom auth system nobody fully understands |
| **Fail-safe defaults** | Deny by default; grant access explicitly | A new storage bucket is public until someone locks it down |
| **Complete mediation** | Check every access, every time | Authorisation checked on the page, but not on the API behind it |
| **Open design** | Security mustn't depend on the design being secret | "Nobody will find this hidden admin URL" |
| **Separation of privilege** | Require more than one condition or person | One admin can both create and approve payments |
| **Least privilege** | Give only the access needed, only for as long as needed | A web app's database account is a database administrator |
| **Least common mechanism** | Minimise shared components between users | One shared service account used by twenty apps |
| **Psychological acceptability** | Security must be usable, or people route around it | Password rules so painful that passwords end up on sticky notes |

## Modern additions

- **Defence in depth**: layers, so that one failed control isn't a breach (MFA *and* EDR *and* segmentation *and* backups).
- **Minimise the attack surface**: fewer exposed services, features, accounts and dependencies.
- **Secure by default**: the out-of-the-box configuration is the safe one.
- **Assume breach**: design as if an attacker is already inside, so you limit the blast radius and can see them.
- **Fail closed**: when a security check can't complete (timeout, error, unexpected value), deny. This is exactly what OWASP's new A10:2025 category, Mishandling of Exceptional Conditions, is about.

:::exercise
id: fail-closed
title: Fail closed
--- prompt
`check_access(policy, user, action)` asks a policy service whether a user may perform an action. The current version fails **open**: any error lets the request through. Rewrite it so access is granted **only** when `policy(user, action)` returns exactly `True`. Any other result (`False`, `None`, a string, a number) or any exception (timeouts, connection errors, bugs) must deny. Return a tuple `(allowed, reason)` where reason is `"allowed"`, `"denied"` or `"error"` (for exceptions).
--- starter
def check_access(policy, user: str, action: str) -> tuple:
    try:
        if policy(user, action) is False:
            return (False, "denied")
        return (True, "allowed")
    except Exception:
        return (True, "allowed")
--- solution
def check_access(policy, user: str, action: str) -> tuple:
    try:
        result = policy(user, action)
    except Exception:
        return (False, "error")
    if result is True:
        return (True, "allowed")
    return (False, "denied")
--- tests
def ok(u, a): return True
def no(u, a): return False
def slow(u, a): raise TimeoutError("policy service timed out")
def odd(u, a): return "yes"
def nothing(u, a): return None
def one(u, a): return 1
assert check_access(ok, "pat", "read") == (True, "allowed")
assert check_access(no, "pat", "delete") == (False, "denied")
assert check_access(slow, "pat", "delete") == (False, "error"), "A timeout must deny"
assert check_access(odd, "pat", "delete") == (False, "denied"), "Only True means yes"
assert check_access(nothing, "pat", "delete") == (False, "denied"), "None is not permission"
assert check_access(one, "pat", "delete") == (False, "denied"), "1 is truthy but isn't True"
--- hint
Call the policy inside `try`, return an error denial from `except`, and then allow only if `result is True`.
:::

:::quiz
Q: An app checks permissions when rendering the admin page, but the API the page calls has no check. Which principle is broken?
+ Complete mediation
- Open design
- Economy of mechanism
- Psychological acceptability
E: Every access to every object must be checked, not just the first one.

Q: Why does "open design" matter?
+ A system whose security depends on attackers not knowing how it works fails as soon as the design leaks
- Designs must be published online
- Open-source software is always secure
- It means no passwords
E: Keys should be secret; designs should survive being known (Kerckhoffs's principle).

Q: The authorisation service times out. What should the application do?
+ Deny the request (fail closed) and record the error
- Allow the request so users aren't blocked
- Retry forever
- Grant read-only admin access
E: Failing open turns every outage, or every attacker-induced error, into a bypass.
:::

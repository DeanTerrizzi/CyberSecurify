---
id: zero-trust
title: Zero Trust Architecture
summary: Replacing "inside the network means trusted" with per-request decisions based on identity, device and context, using NIST SP 800-207 and CISA's maturity model.
minutes: 18
xp: 110
tags: zero trust, architecture, identity, nist, ztna
---

The traditional model was a castle and moat: strong walls at the network edge, and everything inside trusted. Remote work, cloud services and attackers who move laterally from one phished laptop broke it. **Zero trust** starts from a different assumption: **no implicit trust based on network location**. Every request is evaluated on its own merits.

## The core ideas (NIST SP 800-207)

- Every access request is **authenticated and authorised** using all available signals: **identity** (who, how strongly authenticated), **device** (managed? patched? healthy?), and **context** (location, time, behaviour, sensitivity of the resource).
- Access is granted **per session**, with **least privilege**, and re-evaluated continuously.
- A **policy decision point** (the policy engine) decides; **policy enforcement points** (identity-aware proxies, gateways, agents) enforce, in front of every resource.
- All traffic is secured and monitored, wherever it travels, inside or outside.

Google's **BeyondCorp** program, published from 2014 onwards, was an early large-scale example: employees reach internal apps from any network through an identity-aware proxy, with no traditional VPN.

## CISA's Zero Trust Maturity Model

Version 2.0 (2023) describes progress across five **pillars**: **Identity, Devices, Networks, Applications and Workloads, and Data**, plus three cross-cutting capabilities (visibility and analytics, automation and orchestration, governance), through four stages: Traditional, Initial, Advanced and Optimal.

## In practice

- Central SSO with **phishing-resistant MFA** for everything.
- Device management and **posture checks** feeding access decisions.
- **Zero trust network access (ZTNA)** to specific applications instead of VPNs that put users onto whole networks.
- **Microsegmentation** so workloads can only talk to what they need.
- **Just-in-time** privileged access instead of standing admin rights.

:::callout warning Zero trust isn't a product
It's an architecture and a long migration. Be wary of anything sold as "zero trust in a box": legacy applications, service accounts and machine-to-machine traffic are where the real work lies.
:::

:::exercise
id: zt-decision
title: A zero trust access decision
--- prompt
Write `decide(user, device, resource, risk)` returning `"allow"`, `"step-up"` (ask for stronger authentication) or `"deny"`:

1. `"deny"` if the user isn't in any of `resource["groups"]`, or `risk` is `"high"`.
2. For a resource with `sensitivity` `"high"`: `"deny"` unless the device is `managed` **and** `compliant`; then `"step-up"` unless the user's `mfa` is `"fido2"`; otherwise `"allow"`.
3. For other resources: `"step-up"` if the user has no MFA (`mfa` is `None`), or if `risk` is `"medium"` and `mfa` isn't `"fido2"`; otherwise `"allow"`.
--- starter
def decide(user: dict, device: dict, resource: dict, risk: str) -> str:
    pass
--- solution
def decide(user: dict, device: dict, resource: dict, risk: str) -> str:
    if not set(user["groups"]) & set(resource["groups"]) or risk == "high":
        return "deny"
    if resource["sensitivity"] == "high":
        if not (device["managed"] and device["compliant"]):
            return "deny"
        return "allow" if user["mfa"] == "fido2" else "step-up"
    if user["mfa"] is None or (risk == "medium" and user["mfa"] != "fido2"):
        return "step-up"
    return "allow"
--- tests
fin = {"groups": ["finance"], "mfa": "fido2"}
pat = {"groups": ["engineering"], "mfa": "push"}
laptop = {"managed": True, "compliant": True}
byod = {"managed": False, "compliant": False}
payroll = {"groups": ["finance"], "sensitivity": "high"}
wiki = {"groups": ["finance", "engineering"], "sensitivity": "low"}
assert decide(fin, laptop, payroll, "low") == "allow"
assert decide(fin, byod, payroll, "low") == "deny", "Sensitive apps need a managed, compliant device"
assert decide({**fin, "mfa": "push"}, laptop, payroll, "low") == "step-up", "Sensitive apps need phishing-resistant MFA"
assert decide(pat, laptop, payroll, "low") == "deny", "Engineering isn't in finance"
assert decide(pat, byod, wiki, "low") == "allow", "Low-sensitivity apps work from personal devices with MFA"
assert decide(pat, byod, wiki, "medium") == "step-up", "Medium risk asks for stronger MFA"
assert decide({**pat, "mfa": None}, laptop, wiki, "low") == "step-up"
assert decide(fin, laptop, wiki, "high") == "deny", "High-risk sessions are blocked"
--- hint
Check the hard denies first (group membership via a set intersection, high risk), then branch on sensitivity.
:::

:::quiz
Q: What is the central assumption zero trust removes?
+ That being on the internal network makes a request trustworthy
- That users need passwords
- That encryption is useful
- That firewalls exist
E: Location no longer grants trust; every request is evaluated.

Q: What does a policy enforcement point do?
+ Sits in front of resources and applies the policy engine's allow or deny decisions
- Writes the security policy documents
- Stores user passwords
- Scans for vulnerabilities
E: The PDP decides; the PEP enforces.

Q: Which is the clearest zero trust improvement over a traditional VPN?
+ Giving users access to specific applications after checking identity and device, rather than to whole networks
- Faster internet speeds
- Removing MFA
- Allowing all internal traffic
E: ZTNA shrinks what a compromised user or device can reach.
:::

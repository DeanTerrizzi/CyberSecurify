---
id: threat-modeling
title: Threat Modeling
summary: The four questions, data flow diagrams and trust boundaries, STRIDE per element, and keeping threat models light enough that teams actually do them.
minutes: 18
xp: 100
tags: threat modeling, stride, appsec, design, data flow diagrams
---

**Threat modeling** is structured thinking about what can go wrong with a system, before attackers do it for you. It needs no special tools: a whiteboard and the right questions find design flaws that no scanner ever will.

## The four questions

The widely used **Four Question Framework**:

1. **What are we working on?** Draw the system.
2. **What can go wrong?** Find threats.
3. **What are we going to do about it?** Decide mitigations (or accept, transfer, avoid).
4. **Did we do a good job?** Check the model and the fixes.

## Draw it: data flow diagrams

A **data flow diagram (DFD)** has just five elements:

- **External entities**: users, partner systems, anything outside your control
- **Processes**: code that runs (the API, a worker)
- **Data stores**: databases, buckets, queues, caches, log stores
- **Data flows**: how data moves between them
- **Trust boundaries**: where the level of trust changes, such as internet → API, API → database, your account → a SaaS vendor

Threats cluster at trust boundaries, so that's where to look hardest.

## Find threats: STRIDE

| Threat | Violates | Example |
|---|---|---|
| **S**poofing | Authentication | Forged JWT, stolen session |
| **T**ampering | Integrity | Modified request, altered database row |
| **R**epudiation | Non-repudiation | "I never made that transfer" with no audit log to prove otherwise |
| **I**nformation disclosure | Confidentiality | Verbose errors, IDOR, unencrypted traffic |
| **D**enial of service | Availability | Unbounded queries, resource exhaustion |
| **E**levation of privilege | Authorisation | User reaches admin functions |

**STRIDE per element** speeds this up, because each kind of element is prone to particular threats:

| Element | Typical threats |
|---|---|
| External entity | S, R |
| Process | S, T, R, I, D, E |
| Data store | T, I, D (plus R if it holds audit logs) |
| Data flow | T, I, D |

Other techniques complement STRIDE: **attack trees** (an attacker's goal broken into ways to achieve it), **LINDDUN** for privacy threats, and **kill-chain thinking** for how threats combine.

:::exercise
id: stride-per-element
title: STRIDE per element
--- prompt
Elements are dicts with `name`, `type` (`external`, `process`, `store` or `flow`), plus `audit_log: True` for stores that hold audit logs and `crosses_boundary` (bool) for flows. Write `threats(elements)` that returns a sorted list of strings `"<name>: <Category>"` using the STRIDE-per-element table. Only flows that **cross a trust boundary** produce threats. Category names: `Spoofing`, `Tampering`, `Repudiation`, `Information disclosure`, `Denial of service`, `Elevation of privilege`.
--- starter
def threats(elements: list) -> list:
    pass
--- solution
S, T, R, I, D, E = "Spoofing", "Tampering", "Repudiation", "Information disclosure", "Denial of service", "Elevation of privilege"
TABLE = {"external": [S, R], "process": [S, T, R, I, D, E], "store": [T, I, D], "flow": [T, I, D]}

def threats(elements: list) -> list:
    out = []
    for el in elements:
        if el["type"] == "flow" and not el.get("crosses_boundary"):
            continue
        cats = list(TABLE[el["type"]])
        if el["type"] == "store" and el.get("audit_log"):
            cats.append(R)
        out += [f'{el["name"]}: {c}' for c in cats]
    return sorted(out)
--- tests
dfd = [
    {"name": "Customer", "type": "external"},
    {"name": "Orders API", "type": "process"},
    {"name": "Orders DB", "type": "store"},
    {"name": "Audit log", "type": "store", "audit_log": True},
    {"name": "Browser to API", "type": "flow", "crosses_boundary": True},
    {"name": "API to cache", "type": "flow", "crosses_boundary": False},
]
t = threats(dfd)
assert len(t) == 2 + 6 + 3 + 4 + 3, "18 threats in total"
assert "Customer: Spoofing" in t and "Customer: Tampering" not in t, "External entities: spoofing and repudiation"
assert "Audit log: Repudiation" in t and "Orders DB: Repudiation" not in t, "Only audit stores add repudiation"
assert not any(x.startswith("API to cache") for x in t), "Flows inside a trust boundary are skipped"
assert t == sorted(t), "Sorted output"
--- hint
Keep a dict from element type to its STRIDE categories, add Repudiation for audit-log stores, skip flows that don't cross a boundary, then sort.
:::

:::callout tip Keep it light
A threat model that takes three weeks won't be repeated. Twenty minutes at the whiteboard when a design changes, with the output stored next to the code, beats a beautiful document nobody updates.
:::

:::quiz
Q: Where in a data flow diagram should you look hardest for threats?
+ Where data crosses a trust boundary
- Inside a single process
- Only at the database
- At the legend
E: Trust changes are where assumptions break.

Q: A user claims they never changed a payout account, and there's no log either way. Which STRIDE threat is this?
+ Repudiation
- Spoofing
- Tampering
- Elevation of privilege
E: Without trustworthy logs, actions can be denied.

Q: What is the first of the four threat modeling questions?
+ What are we working on?
- Who are the attackers?
- Which tool should we buy?
- What's our CVSS score?
E: You can't find threats in a system you haven't described.
:::

---
id: reference-architectures
title: Enterprise Security Architecture
summary: The building blocks of a modern security architecture, protecting the identity tier with privileged access design, and measuring blast radius with a reachability graph.
minutes: 18
xp: 110
tags: architecture, privileged access, segmentation, tier 0, enterprise
---

Security architects decide how the pieces fit: which controls exist, where they sit, and how they work together so that one failure isn't a catastrophe. This lesson maps the building blocks and the most important design idea of all: **protect the systems that control everything else**.

## The building blocks

| Layer | Typical components |
|---|---|
| Identity | Identity provider and SSO, phishing-resistant MFA, privileged access management (PAM), identity threat detection |
| Endpoints | EDR, device management, hardening baselines, application control |
| Network | Segmentation, firewalls, DNS filtering, secure web gateways, ZTNA (often bundled as SSE or SASE) |
| Email and collaboration | Email security gateway, link and attachment sandboxing, SaaS posture management |
| Applications | Secure SDLC, WAF and API gateways, secrets management |
| Data | Classification, DLP, encryption and key management, backups |
| Cloud | Guardrail policies, CSPM, workload protection, central logging |
| Detection and response | SIEM, SOAR, threat intelligence, incident response retainer |

## Tier 0: protect what controls everything

Some systems control all the others: **domain controllers and Active Directory, the cloud identity provider, PKI, management and deployment tools (SCCM, Intune, configuration management), backup systems and hypervisor management**. This is **tier 0**. Compromise any of it, and the attacker controls everything else.

The **enterprise access model** (often called tiering) protects it:

- Separate **admin accounts** from everyday accounts; tier-0 admins never sign in to ordinary workstations or servers, where their credentials could be stolen.
- Admins work from **privileged access workstations (PAWs)**: hardened devices used only for administration.
- **Just-in-time** elevation with approval and recording, instead of permanent admin rights.
- **Segmentation**: tier-0 systems are reachable only from admin paths.

Most ransomware investigations end with the same finding: a path existed from an ordinary user's laptop to domain admin. Architecture's job is to cut those paths.

## Measuring blast radius

A simple architectural test: if this machine is compromised, what can the attacker reach? Model allowed connections (network paths, credential reuse, admin rights) as a directed graph, and search it from the compromised node.

:::exercise
id: blast-radius
title: Blast radius from a compromised host
--- prompt
`edges` is a list of `(from_host, to_host)` pairs meaning "an attacker on `from_host` can reach and take over `to_host`". Write `blast_radius(edges, start, crown_jewels)` returning `(reachable, jewels)`: the sorted list of every host reachable from `start` (not including `start` itself) and the sorted list of crown jewels among them.
--- starter
from collections import deque

def blast_radius(edges: list, start: str, crown_jewels: set) -> tuple:
    pass
--- solution
from collections import deque

def blast_radius(edges: list, start: str, crown_jewels: set) -> tuple:
    graph = {}
    for a, b in edges:
        graph.setdefault(a, []).append(b)
    seen = {start}
    queue = deque([start])
    while queue:
        node = queue.popleft()
        for nxt in graph.get(node, []):
            if nxt not in seen:
                seen.add(nxt)
                queue.append(nxt)
    seen.discard(start)
    reachable = sorted(seen)
    return reachable, sorted(h for h in reachable if h in crown_jewels)
--- tests
edges = [
    ("fin-ws-042", "file-srv-01"), ("fin-ws-042", "print-srv"),
    ("file-srv-01", "backup-srv"), ("print-srv", "fin-ws-042"),
    ("helpdesk-ws", "sccm-01"), ("sccm-01", "dc-01"),
    ("backup-srv", "helpdesk-ws"),
]
jewels = {"dc-01", "backup-srv", "erp-db"}
reach, hit = blast_radius(edges, "fin-ws-042", jewels)
assert reach == ["backup-srv", "dc-01", "file-srv-01", "helpdesk-ws", "print-srv", "sccm-01"], "A chain leads all the way to the domain controller"
assert hit == ["backup-srv", "dc-01"], "Two crown jewels exposed"
fixed = [e for e in edges if e != ("backup-srv", "helpdesk-ws")]
assert blast_radius(fixed, "fin-ws-042", jewels)[1] == ["backup-srv"], "Cutting one credential path protects tier 0"
assert blast_radius(edges, "erp-db", jewels) == ([], []), "Nothing reachable from an isolated host"
--- hint
Build an adjacency list, then do a breadth-first search with a queue and a `seen` set.
:::

:::quiz
Q: Which system is clearly tier 0?
+ The domain controllers or cloud identity provider
- A marketing web server
- An employee's laptop
- The office printer
E: Systems that control identity control everything.

Q: Why should a domain admin never sign in to an ordinary workstation?
+ If that workstation is compromised, the admin's credentials can be stolen from it
- It's slower
- Workstations can't run admin tools
- It breaks the licence
E: Credential exposure on lower tiers is the classic path to domain compromise.

Q: In blast-radius analysis, cutting a single edge removed access to the domain controller. What does that suggest?
+ The architecture had a single path to tier 0 that should be removed, and others should be monitored
- The graph is wrong
- Domain controllers are unreachable anyway
- Segmentation doesn't matter
E: Attack-path analysis finds the few links whose removal matters most.
:::

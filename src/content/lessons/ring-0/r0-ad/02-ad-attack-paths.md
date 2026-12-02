---
id: ad-attack-paths
title: Active Directory Attack Paths
summary: Thinking in graphs: the relationships attackers chain from a phished user to Domain Admins, certificate services abuse, and finding the choke points that break the most paths.
minutes: 23
xp: 160
tags: active directory, attack paths, bloodhound, graph, adcs, privilege escalation
---

"Defenders think in lists. Attackers think in graphs." That observation (from John Lambert) explains why Active Directory falls so often. No single setting looks dangerous, but chains of ordinary relationships connect almost any user to Domain Admins.

## The relationships that matter

| Edge | Meaning |
|---|---|
| **MemberOf** | Group membership, including nested groups |
| **AdminTo** | Local administrator on a computer |
| **HasSession** | A user is logged on to a computer, so their credentials or tickets can be stolen from it by its admins |
| **GenericAll / GenericWrite / WriteDacl / WriteOwner** | Control over an object: reset passwords, add members, change permissions |
| **ForceChangePassword / AddMember** | Specific rights over users and groups |
| **DCSync** (replication rights) | Ask a domain controller for any account's password hash |
| **AllowedToDelegate** | Kerberos delegation that can be abused for impersonation |
| **Certificate template rights** | Misconfigured AD Certificate Services templates that let a user request a certificate for anyone (the "ESC" family, published in 2021) |

Tools such as **BloodHound** (2016) collect these relationships and compute paths. A typical result: a phished user is in a group that is local admin on a workstation where an IT administrator logs in daily; steal the administrator's credentials from memory, and they have admin rights on a server where a domain admin has a session.

:::widget ad-attack-path
:::

## Choke points

You rarely need to fix everything. Some edges sit on **every** path from ordinary users to tier 0. Remove those, and whole families of paths disappear. Common choke points: administrators logging into lower-tier machines, over-broad local admin groups, stale ACLs on privileged groups, and vulnerable certificate templates. Re-run the analysis after every change, because new paths appear as the organisation changes.

:::exercise
id: attack-path
title: Shortest path and choke points
--- prompt
`edges` is a list of directed `(source, target)` pairs. Write `shortest_path(edges, start, goal)` returning the list of nodes on a shortest path from `start` to `goal` (inclusive), or `None` if there's none; when several shortest paths exist, any one is fine. Then write `choke_points(edges, start, goal)` returning the sorted list of edges whose individual removal leaves **no** path from `start` to `goal`.
--- starter
from collections import deque

def shortest_path(edges: list, start: str, goal: str):
    pass

def choke_points(edges: list, start: str, goal: str) -> list:
    pass
--- solution
from collections import deque

def shortest_path(edges: list, start: str, goal: str):
    graph = {}
    for a, b in edges:
        graph.setdefault(a, []).append(b)
    prev = {start: None}
    queue = deque([start])
    while queue:
        node = queue.popleft()
        if node == goal:
            path = []
            while node is not None:
                path.append(node)
                node = prev[node]
            return path[::-1]
        for nxt in graph.get(node, []):
            if nxt not in prev:
                prev[nxt] = node
                queue.append(nxt)
    return None

def choke_points(edges: list, start: str, goal: str) -> list:
    out = []
    for e in set(edges):
        rest = [x for x in edges if x != e]
        if shortest_path(rest, start, goal) is None:
            out.append(e)
    return sorted(out)
--- tests
edges = [
    ("pat", "Finance-Users"),
    ("Finance-Users", "FIN-WS-042"),
    ("FIN-WS-042", "adm-tkeller"),
    ("adm-tkeller", "Server-Admins"),
    ("Server-Admins", "FS-01"),
    ("FS-01", "da-jlee"),
    ("da-jlee", "Domain Admins"),
    ("Server-Admins", "SCCM-01"),
    ("SCCM-01", "Domain Admins"),
    ("Finance-Users", "Printers"),
]
p = shortest_path(edges, "pat", "Domain Admins")
assert p[0] == "pat" and p[-1] == "Domain Admins" and len(p) == 7, "Six hops via SCCM-01"
assert all((a, b) in edges for a, b in zip(p, p[1:])), "Every step is a real edge"
assert choke_points(edges, "pat", "Domain Admins") == [("FIN-WS-042", "adm-tkeller"), ("Finance-Users", "FIN-WS-042"), ("adm-tkeller", "Server-Admins"), ("pat", "Finance-Users")], "Edges every path uses"
assert shortest_path(edges, "Printers", "Domain Admins") is None
--- hint
Breadth-first search with a `prev` dict gives shortest paths; walk `prev` back from the goal and reverse. For choke points, try removing each edge in turn and check whether a path still exists.
:::

:::quiz
Q: What does a HasSession edge from a computer to an administrator mean for attackers?
+ Anyone with admin rights on that computer may steal the administrator's credentials or tickets from memory
- The administrator owns the computer
- The computer is a domain controller
- Nothing useful
E: Sessions are how privilege flows "upwards" in attack graphs.

Q: Why fix choke points first?
+ Removing an edge that every path depends on breaks many attack paths at once
- They're the easiest settings to change
- Auditors require it
- They're always on domain controllers
E: Prioritise by how many paths a fix removes.

Q: Which right lets an attacker obtain any account's password hash without touching a domain controller's disk?
+ DCSync (directory replication rights)
- ForceChangePassword
- HasSession
- MemberOf
E: Replication rights are tier-0 power; audit who holds them.
:::

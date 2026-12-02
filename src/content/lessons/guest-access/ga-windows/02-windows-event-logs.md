---
id: windows-event-logs
title: Windows Event Logs
summary: The event IDs that tell the story of an intrusion, logon types, Sysmon, and detecting password spraying in code.
minutes: 18
xp: 80
tags: windows, event logs, sysmon, detection, python
---

Windows records security-relevant activity as **events**, each with a numeric ID. SOC analysts know the important ones by heart, because alerts and investigations are built on them.

## Security log events to know

| ID | Meaning | Why it matters |
|---|---|---|
| **4624** | Successful logon | Who logged in, how (logon type) and from where |
| **4625** | Failed logon | Brute force and password spraying |
| **4648** | Logon with explicit credentials | `runas` and lateral movement tools |
| **4672** | Special privileges assigned | An admin-level logon |
| **4688** | Process created | Command lines (when auditing is enabled) |
| **4720** | User account created | Attackers creating backdoor accounts |
| **4728 / 4732** | Member added to a global / local security group | Privilege escalation, e.g. into Administrators |
| **4740** | Account locked out | Guessing in progress |
| **4768 / 4769** | Kerberos TGT / service ticket requested | Kerberoasting shows up as unusual 4769s |
| **4776** | NTLM credential validation | Pass-the-hash and NTLM relay investigations |
| **1102** | The audit log was cleared | Almost always bad news |

In the **System** log, **7045** means a new service was installed, which covers both admin tools like PsExec and attacker persistence.

## Logon types

Event 4624 includes a **logon type**: 2 is interactive (at the keyboard), **3 is network** (for example accessing a file share), 4 batch, 5 service, **10 is RemoteInteractive (RDP)**, 11 cached credentials. An RDP logon (type 10) to a server from an unusual workstation at 3 a.m. is very different from a type 3 logon by a backup service.

## Sysmon

Microsoft's free **Sysmon** tool adds richer events: **1** process creation with hashes and full command lines, **3** network connections, **10** process access (such as something opening LSASS), **11** file creation, **13** registry value set, **22** DNS queries. Many SOCs deploy it everywhere, because it fills gaps in the default logs.

## Spotting password spraying

**Password spraying** tries one or two common passwords against many accounts, staying under each account's lockout limit. In the logs it looks like one source failing against *many different users*, which is the opposite of brute force (many passwords against one user).

:::exercise
id: spray-suspects
title: Find the password sprayer
--- prompt
Each event is a dict like `{"id": 4625, "user": "alice", "src": "10.0.0.5"}`. Write `spray_suspects(events, min_users)` that returns a sorted list of source addresses with failed logons (event 4625) against **at least `min_users` different** accounts.
--- starter
def spray_suspects(events: list, min_users: int) -> list:
    pass
--- solution
def spray_suspects(events: list, min_users: int) -> list:
    targets = {}
    for e in events:
        if e.get("id") == 4625:
            targets.setdefault(e["src"], set()).add(e["user"])
    return sorted(src for src, users in targets.items() if len(users) >= min_users)
--- tests
spray = [{"id": 4625, "user": f"user{i}", "src": "198.51.100.40"} for i in range(30)]
brute = [{"id": 4625, "user": "admin", "src": "203.0.113.9"} for _ in range(50)]
normal = [{"id": 4625, "user": "bob", "src": "10.0.0.31"}, {"id": 4624, "user": "bob", "src": "10.0.0.31"}]
successes = [{"id": 4624, "user": f"user{i}", "src": "10.0.0.8"} for i in range(40)]
events = spray + brute + normal + successes
assert spray_suspects(events, 10) == ["198.51.100.40"], "Only the source failing against many different users is spraying"
assert spray_suspects(events, 1) == ["10.0.0.31", "198.51.100.40", "203.0.113.9"], "With min_users=1 every failing source qualifies, sorted"
assert spray_suspects(successes, 1) == [], "Successful logons (4624) don't count"
--- hint
Group failed events by source and collect the *set* of users each source failed against. Spraying means a big set; brute force means a big count but a set of one.
:::

:::callout interview Interview insight
"How would you detect password spraying versus brute force?" is a favourite SOC question. Brute force: many failures, one account. Spraying: few failures per account, many accounts, often from one source or a small pool, and sometimes ending in a success worth investigating immediately.
:::

:::quiz
Q: Which event ID records a failed logon?
= 4625
E: 4624 is success, 4625 failure.

Q: Event 4624 shows logon type 10. What kind of logon was it?
- Network (file share)
+ Remote Desktop (RemoteInteractive)
- Service
- Batch job
E: Type 10 is RemoteInteractive: an RDP session.

Q: Which event is almost always worth escalating, because attackers do it to cover their tracks?
- 4624
- 4688
+ 1102
- 4768
E: 1102 means the Security log was cleared.

Q: One source fails exactly once against each of 300 accounts. Is that brute force or spraying?
+ Password spraying
- Brute force
E: Spraying tries a few passwords across many accounts to dodge lockouts.
:::

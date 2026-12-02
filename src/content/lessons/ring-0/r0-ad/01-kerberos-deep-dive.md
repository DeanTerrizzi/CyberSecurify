---
id: kerberos-deep-dive
title: Kerberos in Depth
summary: How Kerberos authenticates users and services in Active Directory, message by message, and where AS-REP roasting, Kerberoasting, golden and silver tickets and delegation abuse fit in.
minutes: 24
xp: 160
tags: kerberos, active directory, kerberoasting, golden ticket, windows
---

Kerberos is the authentication protocol at the heart of Active Directory. Almost every serious AD intrusion abuses it somewhere, so defenders and attackers both need to know it message by message.

## The cast

- The **Key Distribution Center (KDC)** runs on every domain controller and has two roles: the **Authentication Service (AS)** and the **Ticket-Granting Service (TGS)**.
- Every account has long-term keys derived from its password (for RC4, the key *is* the NT hash).
- The special **krbtgt** account's key encrypts and signs every ticket-granting ticket in the domain.

## The exchanges

1. **AS-REQ / AS-REP**: the user proves knowledge of their key (pre-authentication: an encrypted timestamp) and receives a **ticket-granting ticket (TGT)**, encrypted with the krbtgt key, plus a session key encrypted with the user's key.
2. **TGS-REQ / TGS-REP**: the user presents the TGT and asks for a **service ticket** for a service principal name (SPN), such as `MSSQLSvc/db01.larkspur.example:1433`. The ticket is encrypted with the **service account's key**.
3. **AP-REQ**: the user presents the service ticket to the service, which decrypts it with its own key and reads the user's identity and groups from the **PAC** (privilege attribute certificate) inside.

:::widget kerberos-flow
:::

## The attacks

| Attack | Abuses | Result |
|---|---|---|
| **AS-REP roasting** | Accounts with pre-authentication disabled: anyone can request an AS-REP containing data encrypted with the user's key | Offline password cracking |
| **Kerberoasting** | Any authenticated user may request a service ticket for any SPN, encrypted with the service account's key | Offline cracking of service account passwords, often privileged and rarely changed |
| **Pass-the-ticket / overpass-the-hash** | Stolen tickets or keys reused from memory | Impersonation without the password |
| **Silver ticket** | A stolen service account key | Forged service tickets for that service |
| **Golden ticket** | The stolen **krbtgt** key | Forged TGTs for any user with any groups: domain-wide persistence |
| **Delegation abuse** | Unconstrained, constrained or resource-based constrained delegation | Impersonating users to other services |

**Defences**: long random (or managed, gMSA) passwords for service accounts; AES-only encryption instead of RC4; pre-authentication everywhere; rotate the krbtgt password **twice** after a compromise (the domain keeps the previous key too); monitor ticket requests.

:::exercise
id: kerberoast-detect
title: Detect Kerberoasting
--- prompt
Events are domain controller 4769 records (service ticket requests): dicts with `user`, `service` and `enc` (`"0x17"` means RC4, `"0x12"` AES-256). Write `kerberoast_alerts(events, threshold, honey_spns)` returning a sorted list of `(user, reason)`:

- `"honeypot"` if the user requested any service in `honey_spns` (decoy accounts nobody should ever use);
- `"rc4-burst"` if the user requested RC4 tickets for at least `threshold` **distinct** services.

A user can appear with both reasons.
--- starter
def kerberoast_alerts(events: list, threshold: int, honey_spns: set) -> list:
    pass
--- solution
def kerberoast_alerts(events: list, threshold: int, honey_spns: set) -> list:
    rc4 = {}
    alerts = set()
    for e in events:
        if e["service"] in honey_spns:
            alerts.add((e["user"], "honeypot"))
        if e["enc"] == "0x17":
            rc4.setdefault(e["user"], set()).add(e["service"])
    for user, services in rc4.items():
        if len(services) >= threshold:
            alerts.add((user, "rc4-burst"))
    return sorted(alerts)
--- tests
ev = [{"user": "r.okafor", "service": f"svc-{i}", "enc": "0x17"} for i in range(12)]
ev += [{"user": "r.okafor", "service": "svc-legacy-backup", "enc": "0x17"}]
ev += [{"user": "pat", "service": "MSSQLSvc/db01", "enc": "0x12"}] * 30
ev += [{"user": "pat", "service": "HTTP/intranet", "enc": "0x17"}, {"user": "pat", "service": "HTTP/intranet", "enc": "0x17"}]
ev += [{"user": "sam", "service": "svc-legacy-backup", "enc": "0x12"}]
assert kerberoast_alerts(ev, 10, {"svc-legacy-backup"}) == [("r.okafor", "honeypot"), ("r.okafor", "rc4-burst"), ("sam", "honeypot")], "Bursts of distinct RC4 requests and any touch of the decoy"
assert kerberoast_alerts(ev, 2, set()) == [("r.okafor", "rc4-burst")], "Repeated requests for the same service don't count twice"
--- hint
Collect a set of RC4-requested services per user, and record honeypot hits as you go. Use a set of tuples for the alerts, then sort.
:::

:::quiz
Q: Why can any domain user perform Kerberoasting?
+ Any authenticated user may request a service ticket for any SPN, and it's encrypted with the service account's key
- Domain users are administrators
- Kerberos has no authentication
- Service accounts have no passwords
E: The KDC doesn't check whether you're allowed to use the service; the service does, later.

Q: Why must krbtgt be reset twice after a golden ticket compromise?
+ The domain accepts tickets signed with the current and the previous krbtgt key
- The first reset is only a test
- Two resets are needed to sync DNS
- It isn't needed
E: Two resets (allowing replication in between) invalidate both keys the attacker might hold.

Q: What makes a ticket-granting ticket valuable to forge?
+ It's encrypted with the krbtgt key, which every domain controller trusts, and carries the user's group memberships
- It contains the user's password
- It never expires
- It's stored in plain text
E: With the krbtgt key, you can mint TGTs for anyone with any groups.
:::

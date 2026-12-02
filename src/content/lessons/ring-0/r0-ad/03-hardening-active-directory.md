---
id: hardening-active-directory
title: Hardening Active Directory
summary: The controls that actually stop AD compromise: tiering, LAPS, Protected Users, service account hygiene, delegation and certificate services fixes, legacy protocol removal, monitoring and recovery.
minutes: 22
xp: 150
tags: active directory, hardening, laps, tiering, windows, identity security
---

Active Directory compromise is the turning point of most ransomware attacks. The good news: a limited set of well-understood controls breaks the common attack paths. The challenge is applying them consistently across years of accumulated configuration.

## Protect privileged accounts

- **Tiering**: separate admin accounts per tier; tier-0 accounts sign in only to tier-0 systems from **privileged access workstations**.
- **Protected Users** group for administrators: no NTLM, no RC4 or DES, no delegation, short ticket lifetimes, no cached credentials.
- **Few domain admins**: delegate specific rights instead; use just-in-time elevation.
- **Mark sensitive accounts** "cannot be delegated".

## Remove easy credential theft

- **LAPS** (built into Windows since 2023): a unique, rotated local administrator password on every machine, which ends lateral movement with one shared local password.
- **Credential Guard** and LSA protection to make memory credential theft harder.
- Disable **NTLM** where possible (Microsoft has deprecated it), require **SMB signing** and **LDAP signing and channel binding** to stop relay attacks.

## Fix service accounts and Kerberos

- Use **group managed service accounts (gMSA)** with automatically rotated, long random passwords; at minimum, 25+ character passwords for SPN accounts.
- **AES only**; phase out RC4.
- No accounts with **pre-authentication disabled** unless absolutely required.
- Remove **unconstrained delegation** from everything except domain controllers.

## Certificate services, ACLs and legacy

- Audit **AD Certificate Services** templates and fix the known vulnerable configurations (enrolee-supplied subject names on authentication templates, over-broad enrolment rights, weak CA settings).
- Review **ACLs** on privileged groups, the domain object (replication rights) and `AdminSDHolder`.
- Disable the **Print Spooler** on domain controllers; patch domain controllers promptly (Zerologon in 2020 let an unauthenticated attacker on the network take over a domain controller).
- In hybrid environments, the **Entra Connect** sync server is tier 0.

## Monitor and prepare to recover

Watch for Kerberoasting bursts, DCSync from non-DCs, changes to privileged groups and GPOs, new services on DCs and certificate requests for privileged users. Keep **offline, tested backups of AD** and a written **forest recovery plan**: if ransomware hits, identity is the first thing to restore, and the first thing you'll need to trust again.

:::exercise
id: ad-audit
title: Audit risky AD accounts
--- prompt
Accounts are dicts with `name`, `privileged` (bool), `spn` (bool), `preauth_required` (bool), `pwd_never_expires` (bool), `last_logon_days` (int), `kind` (`"user"`, `"computer"` or `"dc"`) and `unconstrained_delegation` (bool). Write `audit(accounts)` returning a sorted list of `(name, finding)`:

- `"kerberoastable-privileged"`: a privileged account with an SPN;
- `"asrep-roastable"`: pre-authentication not required;
- `"privileged-pwd-never-expires"`: privileged with a non-expiring password;
- `"unconstrained-delegation"`: unconstrained delegation on anything other than a `"dc"`;
- `"stale-privileged"`: privileged and not logged on for more than 90 days.
--- starter
def audit(accounts: list) -> list:
    pass
--- solution
def audit(accounts: list) -> list:
    out = []
    for a in accounts:
        n = a["name"]
        if a["privileged"] and a["spn"]:
            out.append((n, "kerberoastable-privileged"))
        if not a["preauth_required"]:
            out.append((n, "asrep-roastable"))
        if a["privileged"] and a["pwd_never_expires"]:
            out.append((n, "privileged-pwd-never-expires"))
        if a["unconstrained_delegation"] and a["kind"] != "dc":
            out.append((n, "unconstrained-delegation"))
        if a["privileged"] and a["last_logon_days"] > 90:
            out.append((n, "stale-privileged"))
    return sorted(out)
--- tests
base = {"privileged": False, "spn": False, "preauth_required": True, "pwd_never_expires": False, "last_logon_days": 1, "kind": "user", "unconstrained_delegation": False}
accts = [
    {**base, "name": "pat"},
    {**base, "name": "svc-sql", "privileged": True, "spn": True, "pwd_never_expires": True},
    {**base, "name": "legacy-scanner", "preauth_required": False},
    {**base, "name": "DC01$", "kind": "dc", "unconstrained_delegation": True},
    {**base, "name": "APP02$", "kind": "computer", "unconstrained_delegation": True},
    {**base, "name": "adm-old", "privileged": True, "last_logon_days": 400},
]
assert audit(accts) == [
    ("APP02$", "unconstrained-delegation"),
    ("adm-old", "stale-privileged"),
    ("legacy-scanner", "asrep-roastable"),
    ("svc-sql", "kerberoastable-privileged"),
    ("svc-sql", "privileged-pwd-never-expires"),
], "Domain controllers legitimately have unconstrained delegation; everything else is a finding"
assert audit([{**base, "name": "ok"}]) == []
--- hint
Check each rule independently for every account and collect `(name, finding)` tuples, then sort.
:::

:::quiz
Q: What does LAPS prevent?
+ Attackers reusing one shared local administrator password to move between machines
- Kerberoasting
- Phishing
- DCSync
E: Unique, rotated local admin passwords stop that easy lateral movement.

Q: Which group gives administrators protections such as no NTLM, no RC4 and no delegation?
+ Protected Users
- Domain Users
- Remote Desktop Users
- Account Operators
E: Test before adding service accounts, which may break.

Q: After a ransomware attack, what should usually be restored and trusted first?
+ Identity infrastructure (Active Directory and domain controllers)
- Marketing file shares
- Printers
- Developer laptops
E: Nothing else can be trusted until identity is.
:::

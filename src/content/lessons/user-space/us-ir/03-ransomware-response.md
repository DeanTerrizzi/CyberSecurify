---
id: ransomware-response
title: Responding to Ransomware
summary: How human-operated ransomware unfolds, why segmentation and backups decide the outcome, the response playbook, and the hard question of paying.
minutes: 19
xp: 100
tags: ransomware, incident response, backups, extortion
---

Ransomware is the incident most organisations fear most, and with reason: it can stop hospitals, factories and councils for weeks. Modern ransomware is rarely a worm that spreads on its own. It's usually **human-operated**: criminals break in, spend days or weeks taking over the network, and only then encrypt.

## How an attack unfolds

1. **Initial access**: a phishing email, stolen credentials for a VPN or remote desktop without MFA, or an unpatched internet-facing device (VPN gateways and file-transfer servers are favourite targets). Initial access is often bought from specialist brokers.
2. **Taking over**: credential theft, privilege escalation and lateral movement until the attacker controls Active Directory.
3. **Sabotaging recovery**: deleting shadow copies, finding and destroying backups, disabling security tools.
4. **Stealing data**, for **double extortion**: pay, or we publish it. Some groups now skip encryption and extort with stolen data alone.
5. **Encryption**, usually launched everywhere at once, often at night or on a weekend.

Most groups run as **ransomware-as-a-service**: developers rent the malware and leak site to affiliates, who carry out the intrusions for a share of the ransom.

:::widget ransomware-spread
:::

## The response playbook

- **Contain**: isolate infected machines and network segments, disable compromised accounts, cut remote access paths. Isolate rather than power off where you can.
- **Scope**: which systems, which accounts, and was data stolen? Exfiltration changes your legal obligations.
- **Identify the strain** from the ransom note and file extensions; free decryptors exist for some families (the No More Ransom project collects them).
- **Eradicate**: assume the attacker holds domain admin. Reset privileged credentials (including the Kerberos `krbtgt` account, twice), remove persistence, and close the initial access route, or they'll be back.
- **Recover** from backups you've checked are clean, in priority order (identity first, then critical business systems).
- **Notify**: legal, insurer, regulators, law enforcement and affected people, within the required deadlines.

## Backups decide the outcome

Attackers hunt backups first, so they must survive a domain-admin-level attacker. A common rule of thumb is **3-2-1-1-0**: 3 copies, on 2 different media, 1 offsite, 1 **immutable or offline**, and 0 errors in regular **restore tests**. And restore to a point *before* the attacker got in, not just before encryption: backups taken during the dwell time may contain their persistence.

## To pay or not

Law enforcement agencies advise against paying: it funds crime, there's no guarantee the decryptor works (or that stolen data is deleted), and payers are often targeted again. Paying a group subject to sanctions can also be illegal (in the US, OFAC has warned about this). Yet some organisations still pay when lives or the business are at stake. It's a business and legal decision taken with counsel, not a technical one, and the best way to avoid it is good backups and rehearsal.

:::exercise
id: restore-point
title: Pick a safe restore point
--- prompt
Backups are dicts with `id`, `taken` (ISO string `YYYY-MM-DDTHH:MM:SS`, UTC), `immutable` and `verified` (booleans). Write `restore_point(backups, first_compromise)` that returns the `id` of the **latest** backup that was taken **strictly before** the first compromise and is both immutable and verified (restore-tested). Return `None` if there isn't one.
--- starter
from datetime import datetime

def restore_point(backups: list, first_compromise: str):
    pass
--- solution
from datetime import datetime

def restore_point(backups: list, first_compromise: str):
    cutoff = datetime.fromisoformat(first_compromise)
    good = [b for b in backups if b["immutable"] and b["verified"] and datetime.fromisoformat(b["taken"]) < cutoff]
    if not good:
        return None
    return max(good, key=lambda b: datetime.fromisoformat(b["taken"]))["id"]
--- tests
bk = [
    {"id": "nightly-1125", "taken": "2026-11-25T01:00:00", "immutable": True, "verified": True},
    {"id": "nightly-1127", "taken": "2026-11-27T01:00:00", "immutable": True, "verified": False},
    {"id": "nightly-1128", "taken": "2026-11-28T01:00:00", "immutable": True, "verified": True},
    {"id": "nightly-1129", "taken": "2026-11-29T01:00:00", "immutable": True, "verified": True},
    {"id": "nas-1130", "taken": "2026-11-30T01:00:00", "immutable": False, "verified": True},
]
assert restore_point(bk, "2026-11-28T14:02:11") == "nightly-1128", "The last verified immutable backup before the phishing email"
assert restore_point(bk, "2026-11-28T01:00:00") == "nightly-1125", "A backup taken at the exact moment of compromise isn't safe, and 11-27 was never restore-tested"
assert restore_point(bk, "2026-11-01T00:00:00") is None, "No backup predates the compromise"
--- hint
Filter to immutable, verified backups taken before the cutoff, then take the one with the latest timestamp.
:::

:::quiz
Q: What is double extortion?
+ Stealing data before encrypting, then threatening to publish it as well as withholding the decryptor
- Encrypting the data twice
- Demanding two payments in different currencies
- Attacking two companies at once
E: Even organisations with perfect backups face the leak threat.

Q: Why restore from a backup taken before the first compromise rather than just before encryption?
+ Backups from the dwell time may already contain the attacker's persistence
- Older backups are faster to restore
- Newer backups are always encrypted
- Regulators require it
E: Human-operated attacks often sit in the network for days or weeks before encrypting.

Q: Which backup property matters most against an attacker with domain admin rights?
+ Immutable or offline copies they can't delete or encrypt
- Fast incremental backups
- Compression
- Storing backups on the same file server
E: Attackers deliberately destroy reachable backups before launching encryption.
:::

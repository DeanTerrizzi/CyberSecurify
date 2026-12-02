---
id: attack
title: MITRE ATT&CK
description: The 15 Enterprise tactics (including the 2026 Stealth and Defense Impairment split) and techniques analysts cite most.
icon: Crosshair
---

Q: TA0043
A: **Reconnaissance**: gathering information to plan the attack.

Q: TA0042
A: **Resource Development**: acquiring infrastructure, accounts and tools.

Q: TA0001
A: **Initial Access**: getting a first foothold (phishing, exploiting public-facing apps, valid accounts).

Q: TA0002
A: **Execution**: running attacker-controlled code.

Q: TA0003
A: **Persistence**: keeping access across restarts and credential changes.

Q: TA0004
A: **Privilege Escalation**: gaining higher permissions.

Q: TA0005
A: **Stealth** (renamed from Defense Evasion in v19): hiding activity, for example masquerading.

Q: TA0112
A: **Defense Impairment** (new in v19): breaking defenders' tools and visibility, such as disabling EDR or clearing logs.

Q: TA0006
A: **Credential Access**: stealing passwords, hashes, tickets and tokens.

Q: TA0007
A: **Discovery**: learning about the environment from inside.

Q: TA0008
A: **Lateral Movement**: moving between systems.

Q: TA0009
A: **Collection**: gathering data of interest before taking it.

Q: TA0011
A: **Command and Control**: communicating with compromised systems.

Q: TA0010
A: **Exfiltration**: stealing data out of the network.

Q: TA0040
A: **Impact**: disrupting, destroying or encrypting (ransomware lives here).

Q: T1003.001
A: **OS Credential Dumping: LSASS Memory**.

Q: T1059.001
A: **Command and Scripting Interpreter: PowerShell**.

Q: T1566
A: **Phishing**.

Q: T1078
A: **Valid Accounts**: using legitimate credentials, across several tactics.

Q: T1558.003
A: **Kerberoasting**.

Q: T1486
A: **Data Encrypted for Impact**: ransomware encryption.

Q: T1685
A: **Disable or Modify Tools** (Defense Impairment), which replaced the old Impair Defenses technique (T1562) in the 2026 restructuring.

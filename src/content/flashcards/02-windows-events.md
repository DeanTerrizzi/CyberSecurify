---
id: windows-events
title: Windows Event IDs
description: The Security, System, PowerShell and Sysmon events that analysts reach for first, plus logon types.
icon: ScrollText
---

Q: Event 4624
A: **Successful logon**. Check the logon type, source address and account.

Q: Event 4625
A: **Failed logon**. Bursts suggest password guessing; many accounts from one source suggests spraying.

Q: Event 4648
A: **Logon with explicit credentials** (for example `runas`, or a tool using alternate credentials): common in lateral movement.

Q: Event 4672
A: **Special privileges assigned to a new logon**: an administrator-equivalent account signed in.

Q: Event 4688
A: **A new process was created**. Enable command-line auditing to record arguments.

Q: Events 4697 and 7045
A: **A service was installed** (4697 in the Security log, 7045 in the System log). Attackers install services for persistence and remote execution.

Q: Event 4698
A: **A scheduled task was created**: a persistence and execution favourite.

Q: Event 4720
A: **A user account was created**.

Q: Events 4728, 4732 and 4756
A: A member was **added to a security-enabled** global (4728), local (4732) or universal (4756) group. Watch privileged groups closely.

Q: Event 4740
A: **A user account was locked out**: often the visible side of password guessing.

Q: Events 4768, 4769 and 4771
A: Kerberos: **TGT requested** (4768), **service ticket requested** (4769; Kerberoasting shows up here) and **pre-authentication failed** (4771).

Q: Event 4776
A: **NTLM credential validation** by a domain controller.

Q: Events 1102 and 104
A: **The Security audit log was cleared** (1102) and **a System or other log was cleared** (104). Classic defence impairment.

Q: Event 4104
A: **PowerShell script block logging**: the actual (deobfuscated) script content that ran.

Q: Sysmon events 1, 3, 10, 11 and 22
A: **Process creation** (1), **network connection** (3), **process access** (10; reads of lsass), **file created** (11) and **DNS query** (22).

Q: Logon types 2, 3, 5 and 10
A: **Interactive** at the keyboard (2), **network** such as file shares (3), **service** (5) and **remote interactive**, meaning RDP (10).

Q: Logon types 4, 7, 9 and 11
A: **Batch** such as scheduled tasks (4), **unlock** (7), **new credentials** such as `runas /netonly` (9) and **cached interactive** (11).

---
id: active-directory-101
title: Active Directory 101
summary: Domains, domain controllers, users, groups and Group Policy, Kerberos and NTLM in brief, and why AD is the crown jewel.
minutes: 15
xp: 60
tags: active directory, kerberos, identity, windows
---

Most large organisations manage their Windows users and computers with **Active Directory (AD)**. If attackers control AD, they control the company: every account, every machine, every file share. That's why "domain admin" is the classic goal of an internal penetration test, and why AD security is a career in itself.

## The pieces

- A **domain** (like `corp.larkspur.example`) is a boundary of shared accounts and policy. Domains group into a **forest**.
- **Domain controllers (DCs)** are the servers that store the directory and check logons. Protect them like nothing else.
- **Objects**: users, computers, groups and **organisational units** (OUs, folders for organising objects and applying policy).
- **Group Policy Objects (GPOs)** push settings to computers and users: password policy, firewall rules, scripts. A GPO an attacker can edit is a way to run code on every machine it applies to.

## Privileged groups

| Group | Power |
|---|---|
| **Domain Admins** | Full control of the domain |
| **Enterprise Admins** | Full control of the forest |
| **Administrators** (on DCs) | Effectively domain-wide |
| **Account Operators, Backup Operators** | Powerful in ways people forget |

The account **krbtgt** signs every Kerberos ticket in the domain. Its key is the most sensitive secret in AD.

## How logons work, briefly

- **Kerberos** (port 88) is the default. You prove your identity once to the DC and get a **ticket-granting ticket**, which you trade for **service tickets** to reach specific services. Passwords never cross the network.
- **NTLM** is the older challenge-response protocol, still around for compatibility. It's weaker, and its hashes can be replayed (**pass-the-hash**) or relayed.
- **LDAP** (389, or 636 with TLS) is how programs query the directory.

You'll go deep on Kerberos attacks (Kerberoasting, golden tickets) in the Ring 0 track.

## AD and the cloud

Microsoft's cloud identity service is **Entra ID** (called Azure Active Directory until 2023). Many companies run **hybrid identity**: on-premises AD synchronised with Entra ID. That links the two worlds, so a compromise on one side can spread to the other, and the sync infrastructure itself becomes high-value.

:::callout key Why attackers love AD
AD connects everything, and over the years it accumulates forgotten permissions: a help-desk group that can reset an admin's password, a service account in a privileged group, an admin who logs into ordinary workstations. Attackers chain these into paths to Domain Admin. Defenders map the same paths and cut them.
:::

:::quiz
Q: Which servers store the AD database and authenticate logons?
+ Domain controllers
- File servers
- DNS servers only
- Workstations
E: Domain controllers hold the directory and run Kerberos and LDAP. Protect them as the crown jewels.

Q: Which account's key signs every Kerberos ticket in a domain?
- Administrator
+ krbtgt
- Domain Admins
- SYSTEM
E: Steal krbtgt's key and you can forge tickets for anyone ("golden tickets").

Q: What was Microsoft Entra ID called before 2023?
+ Azure Active Directory
- Office 365 Directory
- Windows Live ID
- Active Directory Federation Services
E: Azure AD was renamed Microsoft Entra ID in 2023.
:::

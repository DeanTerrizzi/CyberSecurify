---
id: ports
title: Ports & Protocols
description: The ports every analyst and tester recognises on sight, and why each one matters for security.
icon: Network
---

Q: TCP 22
A: **SSH**: encrypted remote shell and file transfer. Brute-forced constantly when exposed; use keys, disable root login.

Q: TCP 21 (and 20)
A: **FTP** control (and active-mode data). Credentials travel in plain text; prefer SFTP or FTPS.

Q: TCP 23
A: **Telnet**: unencrypted remote shell. Should be disabled; still found on old network devices and IoT.

Q: TCP 25, 587 and 465
A: **SMTP** server-to-server (25), mail submission with STARTTLS (587), and SMTP over TLS (465).

Q: Port 53
A: **DNS**: UDP for most queries, TCP for zone transfers and large responses. Also abused for tunnelling and C2.

Q: UDP 67 and 68
A: **DHCP** server (67) and client (68). Rogue DHCP servers can redirect traffic.

Q: TCP 80 and 443
A: **HTTP** and **HTTPS**. Most web attacks and most C2 traffic travel over 443.

Q: Port 88
A: **Kerberos**, on domain controllers. Ticket requests here are where Kerberoasting and AS-REP roasting happen.

Q: TCP 135 and 139
A: **MS-RPC endpoint mapper** (135) and **NetBIOS session service** (139). Used for remote management and lateral movement on Windows.

Q: TCP 389, 636 and 3268
A: **LDAP** (389), **LDAPS** (636) and the Active Directory **Global Catalog** (3268).

Q: TCP 445
A: **SMB**: Windows file sharing. Central to lateral movement and to worms such as WannaCry; never expose it to the internet.

Q: UDP 123
A: **NTP** time sync. Accurate time matters for logs and Kerberos; misconfigured servers have been abused for DDoS amplification.

Q: UDP 161 and 162
A: **SNMP** queries (161) and traps (162). Default community strings like "public" leak device details.

Q: TCP 3389
A: **RDP** (Remote Desktop). A leading ransomware entry point when exposed without MFA.

Q: TCP 5985 and 5986
A: **WinRM** over HTTP (5985) and HTTPS (5986): PowerShell remoting, used by admins and attackers alike.

Q: TCP 1433, 3306 and 5432
A: **Microsoft SQL Server** (1433), **MySQL** (3306) and **PostgreSQL** (5432). Databases shouldn't be reachable from the internet.

Q: TCP 6379, 9200 and 27017
A: **Redis** (6379), **Elasticsearch** (9200) and **MongoDB** (27017): often found exposed without authentication, leaking data.

Q: UDP 514
A: **Syslog**: plain-text log shipping. Prefer TLS-encrypted syslog (often TCP 6514) across untrusted networks.

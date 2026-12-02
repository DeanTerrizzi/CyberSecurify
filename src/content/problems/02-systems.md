---
topic: systems
---

:::problem
id: sys-chmod-750
title: chmod 750
difficulty: 1
tags: linux, permissions
--- prompt
After `chmod 750 deploy.sh`, what can users who are neither the owner nor in the file's group do with it?
--- choices
+ Nothing: no read, write or execute
- Read it only
- Read and execute it
- Everything except delete it
--- solution
7 = rwx for the owner, 5 = r-x for the group, **0 = no access** for others.
:::

:::problem
id: sys-suid-octal
title: SUID in octal
difficulty: 2
tags: linux, permissions, suid
answer: 4755
--- prompt
`ls -l` shows `-rwsr-xr-x`. What is this mode in four-digit octal?
--- solution
The `s` in the owner's execute position means SUID (4000) plus execute. Owner rwx = 7, group r-x = 5, others r-x = 5: **4755**.
:::

:::problem
id: sys-4625
title: Event 4625
difficulty: 1
tags: windows, event logs
--- prompt
What does Windows Security event **4625** record?
--- choices
+ An account failed to log on
- An account logged on successfully
- A user account was created
- The audit log was cleared
--- solution
**4625** is a failed logon; 4624 is a success, 4720 an account creation and 1102 a cleared audit log.
:::

:::problem
id: sys-4720
title: Event 4720
difficulty: 2
tags: windows, event logs, persistence
--- prompt
During an investigation you see event **4720** on a domain controller at 03:12, followed by 4732. What likely happened?
--- choices
+ A new user account was created and then added to a security-enabled local group
- A user changed their password and logged off
- A scheduled task ran twice
- A service crashed and restarted
--- solution
4720 is **user account created**; 4732 is a member added to a security-enabled local group. Created at 3 a.m. and added to a privileged group, this is a classic persistence pattern worth escalating.
:::

:::problem
id: sys-logon-type-10
title: Logon type 10
difficulty: 2
tags: windows, logon types
--- prompt
A 4624 event shows **logon type 10**. How did the user log on?
--- choices
+ Remote interactive: Remote Desktop
- Interactive, at the keyboard
- Network, such as accessing a file share
- As a service
--- solution
Type **10 is RemoteInteractive (RDP)**. Type 2 is interactive, 3 network, 5 service and 7 unlock.
:::

:::problem
id: sys-umask
title: umask
difficulty: 2
tags: linux, permissions
answer: 640
--- prompt
With `umask 027`, a program creates a regular file asking for mode 666. What mode does the file get (three octal digits)?
--- solution
The umask removes bits: $666$ with $027$ masked out gives **640** (rw for the owner, r for the group, nothing for others).
:::

:::problem
id: sys-find-suid
title: Finding SUID binaries
difficulty: 1
tags: linux, privilege escalation
--- prompt
Which command lists SUID files on a Linux system, hiding permission errors?
--- choices
+ find / -perm -4000 -type f 2>/dev/null
- ls -la / | grep suid
- chmod -R u+s /
- grep -r SUID /etc
--- solution
`find / -perm -4000` matches files with the SUID bit set; `2>/dev/null` discards "permission denied" noise. Never run the `chmod` option: it would add SUID to everything.
:::

:::problem
id: sys-services-parent
title: Normal parent processes
difficulty: 2
tags: windows, processes, hunting
--- prompt
On a healthy Windows system, which process is the normal parent of `svchost.exe`?
--- choices
+ services.exe
- explorer.exe
- winword.exe
- lsass.exe
--- solution
Service hosts are started by the Service Control Manager, **services.exe**. An `svchost.exe` with another parent (or in the wrong folder) is a classic masquerading red flag.
:::

:::problem
id: sys-shadow
title: Password hashes on Linux
difficulty: 1
tags: linux, credentials
--- prompt
Where does a modern Linux system store local password hashes?
--- choices
+ /etc/shadow, readable only by root
- /etc/passwd, readable by everyone
- /var/log/auth.log
- /home/user/.bash_history
--- solution
**/etc/shadow** holds the hashes; `/etc/passwd` is world-readable and now only contains an `x` placeholder.
:::

:::problem
id: sys-cron-count
title: How often does it run?
difficulty: 2
tags: linux, cron
answer: 4
--- prompt
How many times per week does this cron job run? `*/15 2 * * 1 root /opt/backup.sh`
--- solution
`*/15` in the minute field means minutes 0, 15, 30 and 45; the hour is 2; day of week 1 is Monday. That's **4** runs, all between 02:00 and 02:45 on Mondays.
:::

:::problem
id: sys-sudo-vim
title: A dangerous sudo rule
difficulty: 2
tags: linux, sudo, privilege escalation
--- prompt
`sudo -l` shows `(ALL) NOPASSWD: /usr/bin/vim`. Why is that effectively full root access?
--- choices
+ Vim can run shell commands (for example `:!sh`), and they run as root
- Vim can only edit text files, so it's safe
- It only allows reading files
- NOPASSWD rules are ignored by default
--- solution
Editors, pagers and interpreters can spawn shells. **Any** sudo rule for such a program is a root shell; GTFOBins lists hundreds of them.
:::

:::problem
id: sys-1102
title: Event 1102
difficulty: 2
tags: windows, event logs, defense impairment
--- prompt
Event **1102** appears on a server at 04:00. Which ATT&CK tactic does it most likely indicate if it wasn't planned maintenance?
--- choices
+ Defense Impairment: the Security audit log was cleared
- Initial Access
- Collection
- Reconnaissance
--- solution
1102 means **the audit log was cleared**. Attackers clear logs to hide their tracks; in ATT&CK v19 and later that's Defense Impairment (Clear Windows Event Logs).
:::

:::problem
id: sys-linux-persistence-open
title: Hunting Linux persistence
difficulty: 3
tags: linux, persistence, interview
--- prompt
You suspect a Linux web server is compromised. List the places you'd check for persistence and how.
--- solution
- **cron**: `/etc/crontab`, `/etc/cron.*`, `/var/spool/cron/*` (user crontabs).
- **systemd**: unit files and timers in `/etc/systemd/system`, `/usr/lib/systemd/system`, user units; `systemctl list-timers`.
- **SSH**: `authorized_keys` for every user, including root and service accounts.
- **Accounts**: new users or UID 0 duplicates in `/etc/passwd`; sudoers changes.
- **Shell startup**: `.bashrc`, `.profile`, `/etc/profile.d/`.
- **Libraries and auth**: `/etc/ld.so.preload`, PAM modules.
- **Web root**: web shells in upload directories; recently modified scripts.
- **Kernel**: unexpected modules (`lsmod`).
- Compare against package manager checksums (`rpm -Va`, `debsums`) and a known-good baseline, and look at file times (ctime is harder to fake).
:::

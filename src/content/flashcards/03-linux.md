---
id: linux
title: Linux for Security
description: Files, commands and artefacts every defender and tester uses on Linux systems.
icon: SquareTerminal
---

Q: /etc/passwd vs /etc/shadow
A: `/etc/passwd` lists accounts and is world-readable; `/etc/shadow` holds the password hashes and is readable only by root.

Q: Where are SSH logins and sudo use logged?
A: `/var/log/auth.log` (Debian, Ubuntu) or `/var/log/secure` (RHEL family), and in the systemd journal.

Q: How do you list every SUID binary?
A: `find / -perm -4000 -type f 2>/dev/null`. Compare against a known-good list and GTFOBins.

Q: How do you see what sudo lets you run?
A: `sudo -l`. Any editor, pager, interpreter or `find` in the list is effectively root.

Q: Which files define cron jobs?
A: `/etc/crontab`, `/etc/cron.d/`, `/etc/cron.{hourly,daily,weekly,monthly}/` and per-user crontabs in `/var/spool/cron/`.

Q: Where do SSH public keys that grant access live?
A: `~/.ssh/authorized_keys` for each user, a common persistence spot.

Q: How do you list listening ports with their processes?
A: `ss -tulpn` (or `netstat -tulpn` on older systems).

Q: How do you view the process tree with full commands?
A: `ps auxf` or `pstree -ap`.

Q: What can /proc/PID/ tell you about a suspicious process?
A: `exe` (the binary, even if deleted), `cmdline`, `environ`, `cwd` and open file descriptors in `fd/`.

Q: Which commands show login history?
A: `last` (successful logins from wtmp), `lastb` (failed logins from btmp) and `lastlog`.

Q: How do you find files with Linux capabilities?
A: `getcap -r / 2>/dev/null`. A capability such as `cap_setuid` on an interpreter is a privilege-escalation path.

Q: What does /etc/ld.so.preload do?
A: Lists libraries loaded into **every** program: a powerful rootkit and persistence mechanism if modified.

Q: What does chmod 640 mean?
A: Owner read and write, group read, others nothing.

Q: What are mtime, atime and ctime?
A: Last **modified** (content), last **accessed**, and last **changed** (metadata such as permissions). Timestomping usually alters mtime; ctime is harder to fake.

Q: Which places do attackers favour for staging files?
A: `/tmp`, `/var/tmp` and `/dev/shm` (memory-backed), because they're world-writable.

---
category: linux
---

:::problem
id: ctf-linux-dotfiles
title: Nothing to see here
difficulty: 1
tags: linux, shell
flag: CY{d0tfiles_h1de_n0th1ng}
--- prompt
You've landed on a training box. The flag is somewhere in your home directory, but `ls` shows nothing interesting.

:::widget shell
{"scenario": "basics"}
:::
--- hint
Files whose names start with a dot are hidden from a plain `ls`.
--- hint
`ls -la` shows everything; `cat` reads files.
--- solution
`ls -la` reveals hidden files (and directories) whose names start with a dot. Reading the hidden flag file gives the flag. Dotfiles hide clutter, not secrets.
:::

:::problem
id: ctf-linux-permissions
title: Who can read what?
difficulty: 1
tags: linux, permissions
flag: CY{perm1ss10ns_are_puzzl3s}
--- prompt
You're `dev`. `id` says:

```
uid=1003(dev) gid=1003(dev) groups=1003(dev),1010(ops)
```

A shared folder contains:

```
-rw-r----- 1 root  ops   12 Dec  1 09:00 a.txt
-rw------- 1 root  root  12 Dec  1 09:00 b.txt
-r--r--r-- 1 root  root  12 Dec  1 09:00 c.txt
----r--r-- 1 dev   dev   12 Dec  1 09:00 d.txt
-rw-r--r-- 1 alice alice 12 Dec  1 09:00 e.txt
-rw--w---- 1 root  ops   12 Dec  1 09:00 f.txt
```

An administrator (who can read everything) tells you each file holds one word:

```
a.txt: perm1ss10ns
b.txt: n0p3
c.txt: are
d.txt: n0t
e.txt: puzzl3s
f.txt: w4it
```

The flag is the words from **only the files `dev` can read**, in file-name order, joined with underscores: `CY{word_word_...}`.
--- hint
Linux checks exactly one permission class: owner if you own the file, otherwise group if you're in its group, otherwise others.
--- hint
If you own a file, only the owner bits count, even if the group or others bits would allow more.
--- solution
`a.txt`: group `ops` can read (dev is in ops). `b.txt`: no. `c.txt`: others can read. `d.txt`: dev **owns** it, and the owner bits are `---`, so no, even though group and others could read. `e.txt`: others can read. `f.txt`: group has write only. The readable words are *perm1ss10ns*, *are* and *puzzl3s*.
:::

:::problem
id: ctf-linux-history
title: Shell history tells all
difficulty: 2
tags: linux, bash, encoding
flag: CY{r3v3rs3_th3_p1p3l1n3}
--- prompt
On a compromised build server you find this in `/home/deploy/.bash_history`:

```bash
cd /opt/release
cat notes.txt | base64 -w0 | rev > /tmp/.cache_x
shred -u notes.txt
history -c
```

`notes.txt` is gone, but `/tmp/.cache_x` contains:

```
==gC9Njbxw2MwFDcfNDa091MzJ3M2Njc7l1Q
```
--- hint
Undo the pipeline in reverse order: first `rev`, then `base64 -d`.
--- hint
`echo '...' | rev | base64 -d`
--- solution
The attacker Base64-encoded the file and reversed the result. Reversing the string and decoding it recovers the notes, including the flag. Also note `history -c` only clears the in-memory history of that session; the file had already been written, which is why we could read it.
:::

:::problem
id: ctf-linux-authlog
title: Which one got in?
difficulty: 2
tags: linux, logs, brute force
flag: CY{203.0.113.45_deploy}
--- prompt
Two sources hammered SSH on web01 overnight. One of them succeeded. The flag is `CY{ip_username}` for the brute force that worked.

```
Dec  1 03:10:00 web01 sshd[900]: Failed password for deploy from 203.0.113.45 port 51007 ssh2
Dec  1 03:10:02 web01 sshd[901]: Failed password for invalid user root from 198.51.100.8 port 51014 ssh2
Dec  1 03:10:04 web01 sshd[902]: Failed password for root from 198.51.100.8 port 51021 ssh2
Dec  1 03:10:05 web01 sshd[903]: Failed password for root from 198.51.100.8 port 51028 ssh2
Dec  1 03:10:08 web01 sshd[904]: Failed password for alice from 10.0.0.23 port 51035 ssh2
Dec  1 03:10:11 web01 sshd[905]: Failed password for deploy from 203.0.113.45 port 51042 ssh2
Dec  1 03:10:12 web01 sshd[906]: Failed password for deploy from 203.0.113.45 port 51049 ssh2
Dec  1 03:10:13 web01 sshd[907]: Failed password for root from 198.51.100.8 port 51056 ssh2
Dec  1 03:10:14 web01 sshd[908]: Failed password for deploy from 203.0.113.45 port 51063 ssh2
Dec  1 03:10:16 web01 sshd[909]: Failed password for deploy from 203.0.113.45 port 51070 ssh2
Dec  1 03:10:17 web01 sshd[910]: Failed password for root from 198.51.100.8 port 51077 ssh2
Dec  1 03:10:20 web01 sshd[911]: Failed password for deploy from 203.0.113.45 port 51084 ssh2
Dec  1 03:10:22 web01 sshd[912]: Failed password for deploy from 203.0.113.45 port 51091 ssh2
Dec  1 03:10:24 web01 sshd[913]: Failed password for root from 198.51.100.8 port 51098 ssh2
Dec  1 03:10:27 web01 sshd[914]: Failed password for deploy from 203.0.113.45 port 51105 ssh2
Dec  1 03:10:28 web01 sshd[915]: Failed password for invalid user root from 198.51.100.8 port 51112 ssh2
Dec  1 03:10:29 web01 sshd[916]: Failed password for deploy from 203.0.113.45 port 51119 ssh2
Dec  1 03:10:30 web01 sshd[917]: Failed password for root from 198.51.100.8 port 51126 ssh2
Dec  1 03:10:31 web01 sshd[918]: Failed password for deploy from 203.0.113.45 port 51133 ssh2
Dec  1 03:10:32 web01 sshd[919]: Failed password for root from 198.51.100.8 port 51140 ssh2
Dec  1 03:10:33 web01 sshd[920]: Failed password for root from 198.51.100.8 port 51147 ssh2
Dec  1 03:10:35 web01 sshd[921]: Failed password for deploy from 203.0.113.45 port 51154 ssh2
Dec  1 03:10:37 web01 sshd[922]: Failed password for invalid user root from 198.51.100.8 port 51161 ssh2
Dec  1 03:10:38 web01 sshd[923]: Failed password for root from 198.51.100.8 port 51168 ssh2
Dec  1 03:10:39 web01 sshd[924]: Failed password for deploy from 203.0.113.45 port 51175 ssh2
Dec  1 03:10:41 web01 sshd[925]: Failed password for root from 198.51.100.8 port 51182 ssh2
Dec  1 03:10:43 web01 sshd[926]: Failed password for root from 198.51.100.8 port 51189 ssh2
Dec  1 03:10:45 web01 sshd[927]: Failed password for deploy from 203.0.113.45 port 51196 ssh2
Dec  1 03:10:47 web01 sshd[928]: Failed password for invalid user root from 198.51.100.8 port 51203 ssh2
Dec  1 03:10:48 web01 sshd[929]: Failed password for root from 198.51.100.8 port 51210 ssh2
Dec  1 03:10:51 web01 sshd[930]: Failed password for deploy from 203.0.113.45 port 51217 ssh2
Dec  1 03:10:52 web01 sshd[931]: Failed password for invalid user root from 198.51.100.8 port 51224 ssh2
Dec  1 03:10:55 web01 sshd[932]: Failed password for root from 198.51.100.8 port 51231 ssh2
Dec  1 03:10:56 web01 sshd[933]: Failed password for root from 198.51.100.8 port 51238 ssh2
Dec  1 03:10:58 web01 sshd[934]: Failed password for deploy from 203.0.113.45 port 51245 ssh2
Dec  1 03:10:59 web01 sshd[935]: Failed password for invalid user root from 198.51.100.8 port 51252 ssh2
Dec  1 03:11:01 web01 sshd[936]: Failed password for deploy from 203.0.113.45 port 51259 ssh2
Dec  1 03:11:02 web01 sshd[937]: Failed password for deploy from 203.0.113.45 port 51266 ssh2
Dec  1 03:11:03 web01 sshd[938]: Failed password for root from 198.51.100.8 port 51273 ssh2
Dec  1 03:11:04 web01 sshd[939]: Failed password for deploy from 203.0.113.45 port 51280 ssh2
Dec  1 03:11:07 web01 sshd[940]: Failed password for deploy from 203.0.113.45 port 51287 ssh2
Dec  1 03:11:09 web01 sshd[941]: Failed password for root from 198.51.100.8 port 51294 ssh2
Dec  1 03:11:12 web01 sshd[942]: Failed password for deploy from 203.0.113.45 port 51301 ssh2
Dec  1 03:11:14 web01 sshd[943]: Failed password for root from 198.51.100.8 port 51308 ssh2
Dec  1 03:11:17 web01 sshd[944]: Failed password for deploy from 203.0.113.45 port 51315 ssh2
Dec  1 03:11:19 web01 sshd[945]: Failed password for deploy from 203.0.113.45 port 51322 ssh2
Dec  1 03:11:21 web01 sshd[946]: Failed password for deploy from 203.0.113.45 port 51329 ssh2
Dec  1 03:11:23 web01 sshd[947]: Failed password for deploy from 203.0.113.45 port 51336 ssh2
Dec  1 03:11:25 web01 sshd[948]: Failed password for deploy from 203.0.113.45 port 51343 ssh2
Dec  1 03:11:27 web01 sshd[949]: Failed password for deploy from 203.0.113.45 port 51350 ssh2
Dec  1 03:11:29 web01 sshd[950]: Failed password for deploy from 203.0.113.45 port 51357 ssh2
Dec  1 03:11:31 web01 sshd[951]: Failed password for deploy from 203.0.113.45 port 51364 ssh2
Dec  1 03:11:33 web01 sshd[952]: Failed password for deploy from 203.0.113.45 port 51371 ssh2
Dec  1 03:11:35 web01 sshd[953]: Failed password for deploy from 203.0.113.45 port 51378 ssh2
Dec  1 03:11:37 web01 sshd[954]: Failed password for deploy from 203.0.113.45 port 51385 ssh2
Dec  1 03:11:39 web01 sshd[955]: Failed password for deploy from 203.0.113.45 port 51392 ssh2
Dec  1 03:11:41 web01 sshd[956]: Failed password for deploy from 203.0.113.45 port 51399 ssh2
Dec  1 03:11:43 web01 sshd[957]: Failed password for deploy from 203.0.113.45 port 51406 ssh2
Dec  1 03:11:45 web01 sshd[958]: Failed password for deploy from 203.0.113.45 port 51413 ssh2
Dec  1 03:11:47 web01 sshd[959]: Failed password for deploy from 203.0.113.45 port 51420 ssh2
Dec  1 03:11:49 web01 sshd[960]: Failed password for deploy from 203.0.113.45 port 51427 ssh2
Dec  1 03:11:51 web01 sshd[961]: Failed password for deploy from 203.0.113.45 port 51434 ssh2
Dec  1 03:11:53 web01 sshd[962]: Failed password for deploy from 203.0.113.45 port 51441 ssh2
Dec  1 03:11:55 web01 sshd[963]: Failed password for deploy from 203.0.113.45 port 51448 ssh2
Dec  1 03:11:57 web01 sshd[964]: Failed password for deploy from 203.0.113.45 port 51455 ssh2
Dec  1 03:11:59 web01 sshd[965]: Failed password for root from 198.51.100.8 port 51462 ssh2
Dec  1 03:12:01 web01 sshd[966]: Failed password for root from 198.51.100.8 port 51469 ssh2
Dec  1 03:12:03 web01 sshd[967]: Failed password for root from 198.51.100.8 port 51476 ssh2
Dec  1 03:12:05 web01 sshd[968]: Failed password for root from 198.51.100.8 port 51483 ssh2
Dec  1 03:12:07 web01 sshd[969]: Failed password for root from 198.51.100.8 port 51490 ssh2
Dec  1 03:12:09 web01 sshd[970]: Failed password for root from 198.51.100.8 port 51497 ssh2
Dec  1 03:12:11 web01 sshd[971]: Failed password for root from 198.51.100.8 port 51504 ssh2
Dec  1 03:12:13 web01 sshd[972]: Failed password for root from 198.51.100.8 port 51511 ssh2
Dec  1 03:12:15 web01 sshd[973]: Failed password for root from 198.51.100.8 port 51518 ssh2
Dec  1 03:12:17 web01 sshd[974]: Failed password for root from 198.51.100.8 port 51525 ssh2
Dec  1 03:12:19 web01 sshd[975]: Failed password for root from 198.51.100.8 port 51532 ssh2
Dec  1 03:12:21 web01 sshd[976]: Failed password for root from 198.51.100.8 port 51539 ssh2
Dec  1 03:12:23 web01 sshd[977]: Failed password for root from 198.51.100.8 port 51546 ssh2
Dec  1 03:12:25 web01 sshd[978]: Accepted password for deploy from 203.0.113.45 port 51549 ssh2
Dec  1 03:13:05 web01 sudo:   deploy : TTY=pts/0 ; PWD=/home/deploy ; USER=root ; COMMAND=/usr/bin/cat /etc/shadow
Dec  1 03:18:05 web01 sshd[980]: Accepted publickey for alice from 10.0.0.23 port 50211 ssh2
```
--- hint
Count failures per source, then look for an `Accepted` line from the same source.
--- hint
A successful login from an internal address with a key isn't the attacker.
--- solution
Both 203.0.113.45 and 198.51.100.8 failed dozens of times, but only **203.0.113.45** then logged in (`Accepted password for deploy`), and the very next thing `deploy` did was read `/etc/shadow` with sudo. The 10.0.0.23 key login is normal. In the shell lab's "Hunting in auth.log" scenario you can do the same with `grep`, `sort` and `uniq -c`.
:::

:::problem
id: ctf-linux-privesc
title: From intern to root
difficulty: 2
tags: linux, privilege escalation
flag: CY{m1sc0nf1gs_are_the_r34l_0day}
--- prompt
Authorised exercise: you're a low-privileged intern on a misconfigured server. Read `/root/flag.txt`.

:::widget shell
{"scenario": "privesc"}
:::
--- hint
Start with `sudo -l` and a search for SUID binaries.
--- hint
A SUID-root program that can read files reads them as root. GTFOBins shows how for many common tools.
--- solution
Enumeration finds a SUID-root `base64`: `base64 /root/flag.txt | base64 -d` reads the file with root's privileges. Misconfigurations like this are found far more often than kernel exploits.
:::

:::problem
id: ctf-linux-cron
title: Root runs what you write
difficulty: 3
tags: linux, cron, privilege escalation
flag: CY{cr0n_runs_wh4t_y0u_wr1te}
--- prompt
Authorised exercise: you're `dev` on a build server. Root runs a cleanup job every minute. Make it work for you and read `/root/flag.txt`.

:::widget shell
{"scenario": "cron"}
:::
--- hint
Read `/etc/crontab`, then check the permissions of the script it runs.
--- hint
If you can write to a script root executes, add a line that copies the flag somewhere you can read. `sleep 60` waits for cron here.
--- solution
The cron job runs `/opt/scripts/cleanup.sh` as root, and the script is world-writable. Appending `cat /root/flag.txt > /tmp/f.txt` and waiting a minute makes root copy the flag out. Scripts run by privileged jobs must be writable only by root.
:::

:::problem
id: ctf-linux-incident
title: The compromised web server
difficulty: 3
tags: linux, forensics, incident response
flag: CY{f0ll0w_the_artifacts}
--- prompt
A web server is misbehaving. Investigate: find the web shell, the attacker's IP, their persistence, and the data they staged. The flag is inside what they left behind.

:::widget shell
{"scenario": "incident"}
:::
--- hint
Start in the web server's upload folder and access logs.
--- hint
Persistence on Linux often lives in cron. Staged files like to hide in /tmp, and they're often encoded.
--- solution
The uploads folder holds a PHP web shell; the access log shows who used it; `/etc/crontab` contains a job that fetches from the attacker every five minutes; and a staged, Base64-encoded file in `/tmp` decodes to the flag. Each artefact leads to the next: follow them.
:::

---
id: shell-basics
title: Living in the Shell
summary: Navigate a Linux system from the command line, read files, find hidden ones, and get comfortable with paths.
minutes: 15
xp: 70
tags: linux, command line, bash, basics
---

Most servers on the internet run Linux, and most of them have no graphical interface at all. Attackers who break in land in a **shell**, a text interface where you type commands. So do the defenders investigating them. Being fluent at the command line is one of the clearest dividing lines between people who get hired into technical security roles and people who don't.

## The prompt

A shell shows a **prompt** and waits:

```
student@training:~$
```

That's the user (`student`), the host (`training`), the current directory (`~`, your home directory) and `$` for a normal user. Root's prompt ends in `#` instead, which is why you should always glance at it before running anything destructive.

## Moving around

The filesystem is one tree starting at `/` (the root directory, not to be confused with the root user):

| Command | What it does |
|---|---|
| `pwd` | Print the working (current) directory |
| `ls` | List files; `ls -l` adds details; `ls -a` shows hidden files |
| `cd dir` | Change directory; `cd ..` goes up; `cd` alone goes home |
| `cat file` | Print a file |
| `less file` | Page through a long file |

**Absolute paths** start at `/` (`/var/log/auth.log`); **relative paths** start where you are (`notes/todo.txt`). `~` means your home directory. Files whose names start with a dot (`.bashrc`) are **hidden** from a plain `ls`: a convention for configuration files, and a favourite hiding place for things that want to go unnoticed.

Try it on a real (simulated) Linux machine. Your mission: read the README, then find the flag someone hid in your home directory.

:::widget shell
{"scenario": "basics"}
:::

## Places worth knowing

| Path | What lives there |
|---|---|
| `/etc` | System configuration: users (`/etc/passwd`), password hashes (`/etc/shadow`), scheduled jobs (`/etc/crontab`) |
| `/var/log` | Logs: `auth.log` (Debian/Ubuntu) or `secure` (Red Hat) for logins and sudo |
| `/home/<user>` | Users' files, including shell history (`.bash_history`) |
| `/root` | Root's home directory |
| `/tmp` | Scratch space anyone can write to, which is why attackers stage tools there |
| `/bin`, `/usr/bin` | Programs |

:::callout tip Tab completion and history
Press Tab to complete file and command names, and the up arrow to recall previous commands. Both work in the simulator too. Experienced people type far less than you'd think.
:::

:::quiz
Q: Your prompt ends in `#` instead of `$`. What does that tell you?
+ You are running as root
- You are in your home directory
- The last command failed
- You are in a hidden directory
E: The # prompt marks the root user. Be careful: there's no safety net.

Q: Which command shows hidden files?
- ls -l
+ ls -a
- ls -h
- cat -a
E: -a ("all") includes names that start with a dot.

Q: On Ubuntu, where would you look for SSH login attempts?
+ /var/log/auth.log
- /etc/passwd
- /tmp/ssh.log
- /home/root/logins
E: Authentication events, including SSH and sudo, go to /var/log/auth.log on Debian-based systems (/var/log/secure on Red Hat).
:::

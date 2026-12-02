---
id: linux-permissions
title: Users, Groups and Permissions
summary: Read and change Linux permissions, understand the special SUID, SGID and sticky bits, and see why they matter for privilege escalation.
minutes: 16
xp: 70
tags: linux, permissions, chmod, suid
---

Permissions are where Linux security lives. A single wrong bit can let any user read the password hashes, change a script that root runs, or run a program with root's privileges.

## Users and groups

Every process runs as a **user**, and every user belongs to one or more **groups**. User accounts are listed in `/etc/passwd` (readable by everyone); their password hashes are in `/etc/shadow` (readable only by root). The superuser, **root**, has user ID 0 and bypasses permission checks. Commands such as `id`, `whoami` and `groups` tell you who you are.

## Reading permissions

`ls -l` shows ten characters before each file:

```
-rwxr-x---  1 alice  devs  4096 Nov 30 09:12 deploy.sh
```

- The first character is the type: `-` file, `d` directory.
- Then three triplets: **owner** (`rwx`), **group** (`r-x`), **others** (`---`).
- `r` read, `w` write, `x` execute. On a directory, `x` means you may enter it and `r` means you may list it.

Each triplet is also a digit: read is 4, write 2, execute 1, added together. So `rwxr-x---` is **750**.

:::widget permissions
{"mode": 492}
:::

## Changing permissions

- `chmod 600 file`: owner can read and write; nobody else can do anything.
- `chmod u+x script.sh`: add execute for the owner.
- `chown alice:devs file`: change owner and group (needs root).

## The special bits

- **SUID** (4000): when the file is a program, it runs with the **owner's** privileges, not the caller's. `passwd` is SUID root so ordinary users can update `/etc/shadow`. A SUID-root program with a bug, or one that can run other commands, is a classic privilege escalation.
- **SGID** (2000): runs with the file's group; on a directory, new files inherit its group.
- **Sticky bit** (1000): on a shared directory such as `/tmp`, users can only delete their own files.

Auditors and attackers both hunt for SUID files with `find / -perm -4000 -type f 2>/dev/null`. The `2>/dev/null` throws away the many "Permission denied" errors.

:::widget shell
{"scenario": "permissions"}
:::

:::callout warning World-writable is a red flag
A file anyone can write to (`-rw-rw-rw-`, mode 666) is a problem; a world-writable *script that root runs on a schedule* is a privilege escalation waiting to happen. You'll exploit exactly that in the Ethical Hacking module.
:::

:::quiz
Q: What octal mode is `rw-r--r--`?
= 644
E: Owner rw = 6, group r = 4, others r = 4.

Q: A program owned by root has the SUID bit set. When an ordinary user runs it, whose privileges does it run with?
+ root's
- the ordinary user's
- the group's
- nobody's
E: SUID makes the program run as its owner, which is exactly why buggy SUID-root programs are dangerous.

Q: On a directory, what does the execute (x) permission allow?
- Running the files inside
+ Entering the directory and accessing files inside by name
- Deleting the directory
- Listing the file names
E: For directories, x is "search": cd into it and reach files by name. Listing needs r.

Q: Why do people add `2>/dev/null` to a find command run as a normal user?
+ To discard the many "Permission denied" error messages
- To make it run as root
- To save the results to a file
- To search faster
E: 2> redirects error output (stream 2). /dev/null discards it.
:::

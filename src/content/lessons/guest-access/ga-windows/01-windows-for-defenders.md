---
id: windows-for-defenders
title: Windows for Defenders
summary: The processes, registry keys, services and built-in tools that matter when you investigate a Windows machine.
minutes: 15
xp: 60
tags: windows, processes, registry, powershell, lolbins
---

Most corporate laptops and many servers run Windows, so most intrusions touch it. Knowing what *normal* looks like on Windows is what lets an analyst spot the abnormal in seconds.

## Processes and their family tree

A healthy Windows machine has a predictable process tree. Learn the regulars:

| Process | What it is | Suspicious when… |
|---|---|---|
| `explorer.exe` | The desktop and file browser, parent of programs a user starts | there are several, or it runs from an odd path |
| `svchost.exe` | Hosts Windows services | its parent isn't `services.exe`, or it runs outside `C:\Windows\System32` |
| `lsass.exe` | Handles logons and holds credentials in memory | anything unusual reads its memory |
| `services.exe` | Starts and manages services | there's more than one |
| `winlogon.exe` | Manages interactive logons | it spawns odd children |

Parent-child relationships are gold for detection. Word (`WINWORD.EXE`) should never start `powershell.exe`; a web server worker should never start `cmd.exe`. Malware also hides by **masquerading**: a file called `svchost.exe` sitting in a user's Downloads folder is not the real one.

## The registry

The registry is Windows' configuration database: hives such as `HKEY_LOCAL_MACHINE` (machine-wide) and `HKEY_CURRENT_USER` (per user). Attackers use it for **persistence**, most famously the Run keys:

```
HKCU\Software\Microsoft\Windows\CurrentVersion\Run
HKLM\Software\Microsoft\Windows\CurrentVersion\Run
```

Anything listed there starts at logon. Services, scheduled tasks and WMI subscriptions are the other classic persistence spots.

## Accounts and SIDs

Every account has a **security identifier (SID)**. The built-in Administrator account's SID ends in **500**; renaming the account doesn't change that. **UAC** (User Account Control) means even administrators run with standard rights until something asks to elevate.

## PowerShell and living off the land

PowerShell can do almost anything an administrator can, which makes it a favourite of attackers too. Defenders turn on **Script Block Logging** (event 4104), which records the code that actually ran, even after attackers' obfuscation is unwrapped.

Attackers also "live off the land", abusing signed Windows tools (**LOLBins**) so their activity blends in:

- `certutil.exe -urlcache -f http://…` downloads files.
- `rundll32.exe` runs code from a DLL.
- `mshta.exe` runs HTML applications, including remote ones.
- `vssadmin.exe delete shadows` destroys recovery points, a ransomware favourite.

None of these are malicious on their own. Context (who, when, which parent, which arguments) decides.

:::callout key Normal is the baseline
You can't memorise every attack, but you can learn what normal looks like. Most detections boil down to "this process, user or connection is unusual for this machine".
:::

:::quiz
Q: Which parent process is normal for svchost.exe?
+ services.exe
- explorer.exe
- WINWORD.EXE
- cmd.exe
E: Services are started by services.exe. An svchost.exe with any other parent deserves a closer look.

Q: Why does reading lsass.exe memory signal an attack?
+ LSASS holds credentials, so dumping its memory is how attackers steal password hashes and tickets
- LSASS controls the network
- LSASS memory contains the registry
E: Credential dumping tools target LSASS. Defenders protect it (for example with Credential Guard) and alert on access to it.

Q: An account was renamed from Administrator to "svc-print". How can you still tell it's the built-in admin?
+ Its SID ends in 500
- Its name ends in admin
- It is in the Run key
- It has no password
E: The relative ID 500 identifies the built-in Administrator whatever it's called.
:::

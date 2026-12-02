---
id: ir-forensics
title: Incident Response & Forensics
description: Lifecycle phases, evidence handling and the artefacts that answer "what happened?".
icon: Siren
---

Q: The classic incident response phases
A: Preparation; detection and analysis; containment; eradication; recovery; lessons learned. (NIST SP 800-61 Rev. 3, from 2025, frames IR around the CSF 2.0 functions.)

Q: Containment vs eradication
A: **Containment** stops the spread (isolate, disable accounts); **eradication** removes every foothold (malware, persistence, stolen credentials).

Q: Order of volatility
A: Collect the most short-lived evidence first: memory, then network state and processes, then disk, then remote logs and backups.

Q: Chain of custody
A: A record of who collected and handled each piece of evidence, when and how, proving its integrity.

Q: Why hash evidence?
A: A SHA-256 hash taken at collection proves later that the evidence hasn't changed.

Q: Prefetch
A: Windows artefact created when a program runs: strong evidence of **execution**, with run counts and times.

Q: Amcache and Shimcache
A: Windows records of programs present or run. Shimcache often only proves a file **existed**.

Q: $MFT and the USN journal
A: NTFS's master file table and change journal: a detailed file-system timeline.

Q: SRUM
A: System Resource Usage Monitor: per-application network and resource use over recent weeks.

Q: LNK files and jump lists
A: Evidence that files were **opened**, including from removable drives and network shares.

Q: Timestomping
A: Faking file timestamps to blend in. NTFS keeps two sets of timestamps per file, which helps spot it.

Q: Memory forensics
A: Analysing RAM (for example with Volatility) for processes, connections, injected code and decrypted data invisible on disk.

Q: Dwell time
A: How long an attacker was inside before detection.

Q: IOC vs IOA
A: Indicators of **compromise** are artefacts (hashes, IPs); indicators of **attack** are behaviours (credential dumping). Behaviours last longer.

Q: Why normalise timestamps to UTC?
A: Sources log in different time zones and formats; without normalisation the timeline is wrong.

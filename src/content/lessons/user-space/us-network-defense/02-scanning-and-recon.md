---
id: scanning-and-recon
title: Scanning from Both Sides
summary: How port scans work, what open, closed and filtered mean, what defenders see, and how to spot a scanner in flow logs.
minutes: 17
xp: 90
tags: scanning, nmap, reconnaissance, detection, python
---

Before attackers can exploit something, they have to find it. Defenders scan their own networks for the same reason: you can't protect what you don't know is there. Only ever scan systems you own or are authorised to test; the lab below is a simulated network inside the app.

## Scan types

Tools such as **Nmap** probe ports and interpret the answers:

- **TCP connect scan**: completes the full handshake. Reliable, needs no special privileges, and shows up in the target's application logs.
- **SYN ("half-open") scan**: sends SYN, notes the reply, then sends RST instead of finishing. Faster and quieter at the application layer, but still very visible to firewalls and IDS.
- **UDP scan**: slow and ambiguous, because silence can mean open *or* filtered.

Results:

- **Open**: something answered (SYN-ACK).
- **Closed**: the host answered "nothing here" (RST).
- **Filtered**: no answer at all, usually because a firewall dropped the probe.

:::widget port-scan
:::

## Beyond ports

Scanners also grab **banners** and fingerprint versions ("OpenSSH 8.2"), guess the operating system from TCP/IP quirks, and run scripts that check for known vulnerabilities. Internet-wide scanning services index exposed systems constantly, which is why a newly exposed database can be found within hours.

## What defenders see

A scan looks like **one source touching many ports or many hosts in a short time**, mostly getting resets or silence. Network flow logs (NetFlow, Zeek, cloud VPC flow logs) capture exactly that: source, destination, port, bytes, time.

:::exercise
id: detect-port-scan
title: Spot scanners in flow logs
--- prompt
Each flow is a tuple `(src, dst, dport)`. Write `scanners(flows, threshold)` that returns a sorted list of source IPs that contacted **at least `threshold` distinct (destination, port) pairs**.
--- starter
def scanners(flows: list, threshold: int) -> list:
    pass
--- solution
def scanners(flows: list, threshold: int) -> list:
    seen = {}
    for src, dst, dport in flows:
        seen.setdefault(src, set()).add((dst, dport))
    return sorted(src for src, targets in seen.items() if len(targets) >= threshold)
--- tests
vertical = [("203.0.113.5", "10.0.0.10", p) for p in range(1, 1001)]
horizontal = [("10.30.7.41", f"10.30.0.{h}", 445) for h in range(1, 255)]
browsing = [("10.0.4.15", "198.51.100.20", 443)] * 500 + [("10.0.4.15", "198.51.100.21", 443)] * 50
flows = vertical + horizontal + browsing
assert scanners(flows, 100) == ["10.30.7.41", "203.0.113.5"], "Both the port scan and the subnet sweep, but not the busy browser"
assert scanners(browsing, 3) == [], "Many connections to the same two targets aren't a scan"
assert scanners([], 1) == [], "No flows, no scanners"
--- hint
Count *distinct* (destination, port) pairs per source with a set. A busy client makes many connections to a few targets; a scanner makes a few connections to many.
:::

:::quiz
Q: A scan reports port 3389 as "filtered". What does that most likely mean?
+ A firewall dropped the probe, so no reply came back
- RDP is running
- The host replied with RST
- The host is down
E: Closed ports answer with RST; filtered ones are silent.

Q: Which scan completes the full TCP handshake?
+ Connect scan
- SYN scan
- UDP scan
- ACK scan
E: The connect scan uses the operating system's normal connect() call, completing the handshake.

Q: One internal workstation contacts port 445 on 250 different hosts in two minutes. What is it most likely doing?
+ A horizontal sweep for SMB, typical of a worm or an attacker looking to move laterally
- Normal file sharing
- Downloading updates
- Browsing the web
E: Many hosts on one port in a short time is a sweep. On a user's machine, that's a strong lateral-movement signal.
:::

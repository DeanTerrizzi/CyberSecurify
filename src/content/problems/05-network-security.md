---
topic: network-security
---

:::problem
id: ns-rule-order
title: First match wins
difficulty: 2
tags: firewalls
--- prompt
A first-match firewall has: (1) allow TCP 443 from any, (2) deny all from 203.0.113.0/24, (3) allow TCP 22 from 10.0.0.0/8, (4) deny all. Can 203.0.113.9 reach port 443?
--- choices
+ Yes: rule 1 matches first, so the deny in rule 2 never applies
- No: rule 2 blocks that network
- No: rule 4 denies everything
- Only over UDP
--- solution
Rule order matters: the broad allow sits above the block. To block that network everywhere, move rule 2 to the top.
:::

:::problem
id: ns-stateful
title: Stateful firewalls
difficulty: 1
tags: firewalls
--- prompt
What does a stateful firewall do that a simple packet filter doesn't?
--- choices
+ Tracks connections, so reply traffic for an allowed outbound connection is permitted automatically
- Encrypts traffic
- Inspects only MAC addresses
- Blocks all UDP
--- solution
It keeps a **connection table**, so you write rules for who may start connections and replies follow automatically.
:::

:::problem
id: ns-syn-scan
title: Reading a SYN scan
difficulty: 1
tags: scanning, nmap
--- prompt
During a SYN scan, a port answers with **RST/ACK**. What does Nmap report?
--- choices
+ closed
- open
- filtered
- open|filtered
--- solution
SYN-ACK means **open**, RST means **closed** (the host is reachable but nothing listens), and no response or an ICMP error means **filtered**.
:::

:::problem
id: ns-scan-detect
title: Spotting a scan
difficulty: 2
tags: detection, scanning
--- prompt
Which pattern in firewall logs most strongly suggests a vertical port scan?
--- choices
+ One source touching hundreds of different ports on one host within a minute, mostly rejected
- Many sources connecting to port 443 on a web server
- One host sending large DNS responses
- Steady traffic between two servers on one port
--- solution
**Many distinct destination ports from one source** in a short window, mostly failing, is the signature of a vertical scan. A horizontal scan is one port across many hosts.
:::

:::problem
id: ns-suricata-rule
title: Read an IDS rule
difficulty: 2
tags: ids, suricata
--- prompt
What does this rule alert on? `alert http any any -> $HOME_NET any (msg:"Possible web shell"; http.uri; content:"cmd="; nocase; sid:1000001; rev:1;)`
--- choices
+ HTTP requests into the home network whose URI contains "cmd=" in any letter case
- Any traffic containing the word "shell"
- Outbound DNS queries for cmd.com
- Only responses from web servers
--- solution
The rule matches HTTP traffic towards `$HOME_NET` where the **URI** contains `cmd=`, case-insensitively. It's noisy on its own; real rules add more context.
:::

:::problem
id: ns-arp-mitm
title: Detecting ARP spoofing
difficulty: 2
tags: arp, mitm
--- prompt
Which observation suggests ARP spoofing on a LAN?
--- choices
+ The gateway's IP address suddenly maps to a different MAC address, one that also belongs to a workstation
- A host sends many DNS queries
- A switch port goes down
- DHCP leases expire
--- solution
Two IPs (including the **gateway**) resolving to the same MAC, or a gateway MAC that changes, is the classic sign. Dynamic ARP inspection on switches prevents it.
:::

:::problem
id: ns-segmentation
title: Why segment?
difficulty: 1
tags: segmentation
--- prompt
What is the main security benefit of network segmentation?
--- choices
+ It limits lateral movement, so one compromised machine can't reach everything
- It makes traffic faster
- It replaces the need for patching
- It encrypts all internal traffic
--- solution
Segmentation shrinks the **blast radius**. The ransomware lab shows the difference it makes.
:::

:::problem
id: ns-dns-tunnel
title: DNS tunnelling signs
difficulty: 2
tags: dns, exfiltration
--- prompt
Which DNS pattern most suggests data exfiltration through DNS tunnelling?
--- choices
+ Thousands of unique, long, random-looking subdomains of one rarely seen domain
- Many queries for a popular CDN
- A few queries for internal hostnames
- AAAA queries from a dual-stack host
--- solution
Tunnels pack data into names, producing **long, high-entropy, unique subdomains** under one domain, often with TXT or NULL records.
:::

:::problem
id: ns-ids-ips
title: IDS or IPS?
difficulty: 1
tags: ids, ips
--- prompt
What's the key difference between an IDS and an IPS?
--- choices
+ An IPS sits inline and can block traffic; an IDS watches a copy and alerts
- An IDS is always cloud-based
- An IPS only works on Linux
- There's no difference
--- solution
Inline placement lets an **IPS block**, at the cost of risk: a false positive or failure can stop legitimate traffic.
:::

:::problem
id: ns-vpn-mfa
title: Edge device priority
difficulty: 2
tags: vpn, edge devices
--- prompt
Which exposure most deserves immediate attention?
--- choices
+ A VPN gateway with a KEV-listed vulnerability and no MFA on VPN logins
- An internal printer with an old firmware version
- A test web server with a self-signed certificate on an isolated VLAN
- A workstation with an outdated screensaver
--- solution
Internet-facing edge devices with **known exploited** flaws, and remote access without MFA, are among the most common ransomware entry points.
:::

:::problem
id: ns-egress
title: Egress filtering
difficulty: 2
tags: firewalls, c2
--- prompt
Why do mature networks restrict **outbound** traffic from servers?
--- choices
+ It stops compromised servers from reaching attacker infrastructure for C2 and exfiltration, and blocks reverse shells
- Outbound traffic is always malicious
- It improves DNS performance
- Regulations require blocking all outbound traffic
--- solution
Servers rarely need to talk to the whole internet. **Egress filtering** to known destinations breaks many attack stages.
:::

:::problem
id: ns-design-open
title: Segment a flat network
difficulty: 3
tags: segmentation, architecture, interview
--- prompt
A 400-person company has one flat network: workstations, servers, printers, domain controllers and building management systems. Outline a segmentation plan.
--- solution
- Separate zones: **user workstations**, **servers** (split by sensitivity), **domain controllers and tier-0** systems, **management** (admin interfaces), **OT/IoT and printers**, **guest Wi-Fi**.
- Default-deny between zones; allow only required flows (workstations → specific server ports; admin access to tier 0 only from privileged workstations).
- Block workstation-to-workstation SMB and RDP to limit lateral movement.
- Restrict server egress to known destinations.
- Log inter-zone traffic to the SIEM; roll out gradually, using flow logs to discover required connections first.
:::

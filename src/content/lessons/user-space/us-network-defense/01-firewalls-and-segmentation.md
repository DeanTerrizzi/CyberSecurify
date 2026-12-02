---
id: firewalls-and-segmentation
title: Firewalls and Segmentation
summary: Stateless and stateful firewalls, rule order and default deny, DMZs, segmentation and microsegmentation.
minutes: 16
xp: 80
tags: firewalls, segmentation, network security, dmz
---

A firewall decides which traffic may pass between networks. It's one of the oldest controls in security and still one of the most important, especially *inside* the network, where flat networks let one infected laptop reach everything.

## How firewalls decide

- **Stateless** (packet filter): each packet is judged alone on its addresses, ports and protocol. Fast, but it must explicitly allow return traffic.
- **Stateful**: tracks connections, so replies to traffic you allowed out come back automatically, and unsolicited inbound packets are dropped.
- **Next-generation firewalls** add application awareness, user identity and intrusion prevention.

Rules are usually evaluated **top to bottom, first match wins**. Two consequences:

1. Order matters: a broad "allow" above a specific "deny" makes the deny dead code.
2. The last rule should be **deny everything else** (default deny). Anything you didn't explicitly allow is blocked.

Fix this leaky rule set until every packet is handled as intended:

:::widget firewall-rules
:::

## Segmentation

Putting everything on one flat network means a single compromised machine can reach every server. **Segmentation** divides the network into zones with controls between them:

- A **DMZ** holds internet-facing servers, so a compromised web server doesn't sit next to the database.
- **User**, **server**, **management** and **OT/industrial** networks are separated; admins reach servers through hardened jump hosts.
- **Microsegmentation** applies policy per workload (often in software, in the cloud or on hosts), so even servers in the same segment can only talk where needed.

Good segmentation turns a breach of one machine into a contained incident. It's also one of the most effective controls against ransomware spreading over SMB and RDP.

:::callout key Egress matters too
Many organisations filter inbound traffic carefully and let anything out. Restricting outbound traffic (servers that never need the internet shouldn't reach it) blocks command-and-control and exfiltration, and makes alerts on what does try to leave far more meaningful.
:::

:::quiz
Q: A firewall has "allow tcp any → web server any port" as rule 1 and "deny tcp any → web server port 22" as rule 2. Is SSH to the web server blocked?
- Yes
+ No: rule 1 matches first, so rule 2 never applies
E: First match wins. Specific denies must come before broad allows (or, better, allow only what's needed).

Q: What does a stateful firewall do that a stateless one doesn't?
+ Tracks connections and automatically allows their return traffic
- Inspects encrypted content
- Blocks all inbound traffic
- Works only on IPv6
E: State tracking means you write rules for who may start connections; replies are handled automatically.

Q: Which design best limits a compromised web server's ability to reach the payroll database?
+ Put internet-facing servers in a DMZ with rules allowing only the specific connections they need
- Give the web server a strong password
- Use a single flat network with a strong perimeter firewall
- Turn off logging
E: Segmentation with least-privilege rules contains the compromise.
:::

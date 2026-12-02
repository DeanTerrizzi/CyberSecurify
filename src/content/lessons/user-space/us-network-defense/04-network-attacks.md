---
id: network-attacks
title: Classic Network Attacks
summary: ARP spoofing and man-in-the-middle, DNS spoofing, rogue Wi-Fi, denial of service, and the defences for each.
minutes: 16
xp: 70
tags: network attacks, mitm, arp, ddos, wifi
---

Many network protocols were designed when everyone on a network was trusted. Attackers exploit that trust, especially on local networks and Wi-Fi.

## Man-in-the-middle on the local network

**ARP** maps IP addresses to MAC addresses on a local network, and it trusts every answer. In **ARP spoofing**, an attacker announces "the gateway's IP is at *my* MAC address", so victims send their traffic through the attacker, who can read or alter anything not encrypted. Defences: switch features such as **Dynamic ARP Inspection**, network access control, and above all **encryption everywhere** (TLS, SSH, VPNs), so a man in the middle sees only ciphertext and fails certificate checks.

## DNS spoofing and hijacking

Forged DNS answers (or a compromised router changing which resolver you use) send victims to the attacker's servers. Defences: trusted resolvers, DNSSEC validation, encrypted DNS (DoH/DoT), and TLS certificate checks as a backstop: a spoofed site can't present a valid certificate for the real name.

## Wi-Fi attacks

- **Evil twin**: a rogue access point with a familiar name lures devices to connect.
- **Weak pre-shared keys**: WPA2-Personal handshakes can be captured and the password cracked offline if it's weak.
- Defences: **WPA3**, enterprise Wi-Fi (802.1X) with certificate validation, and treating public Wi-Fi as hostile (VPN, HTTPS only).

## Denial of service

- **Volumetric** floods saturate bandwidth, often via **reflection and amplification** (DNS, NTP, memcached).
- **Protocol** attacks exhaust connection tables (SYN floods).
- **Application-layer** attacks send expensive requests (search queries, logins) that look legitimate.

Large attacks are absorbed by upstream **DDoS protection** services and CDNs; applications add rate limiting, caching and autoscaling. Record-breaking attacks have reached multiple terabits per second, far beyond what any single organisation could absorb on its own.

:::callout key Encryption defeats most local attacks
Nearly every attack in this lesson is either blocked or reduced to denial of service when traffic is authenticated and encrypted end to end. "Assume the local network is hostile" is a good default.
:::

:::quiz
Q: What does ARP spoofing let an attacker do?
+ Redirect local traffic through their machine by claiming another device's IP address
- Crack Wi-Fi passwords
- Forge TLS certificates
- Change DNS records on the internet
E: Poisoned ARP caches send traffic to the attacker's MAC address.

Q: Why does HTTPS limit the damage of a man-in-the-middle position?
+ The attacker can't read the traffic, and can't impersonate the site without a valid certificate
- HTTPS blocks ARP
- HTTPS hides IP addresses
- HTTPS prevents denial of service
E: The man in the middle sees ciphertext; trying to substitute their own certificate triggers warnings.

Q: Which attack sends small spoofed requests to servers that reply with much larger answers to the victim?
+ Reflection and amplification
- SYN flood
- Evil twin
- ARP spoofing
E: Amplification abuses UDP services whose responses are many times larger than the requests.
:::

---
id: layers-and-packets
title: Layers and Packets
summary: How data crosses a network in layers, what encapsulation means, and how to read a packet field by field.
minutes: 15
xp: 60
tags: networking, osi model, tcp/ip, packets
---

When you load a web page, your request doesn't travel as one neat message. It is chopped into **packets**, each wrapped in several layers of headers, passed hop by hop across networks, and reassembled at the other end. Defenders read those headers to spot attacks; attackers forge them to hide or to trick systems. Either way, you need to know the layers.

## Two models

The **OSI model** has seven layers and is mostly used as a shared vocabulary. The **TCP/IP model**, which describes how the internet actually works, has four:

| TCP/IP layer | OSI layers | What it does | Examples |
|---|---|---|---|
| **Application** | 5–7 | The data programs care about | HTTP, DNS, SMTP, SSH |
| **Transport** | 4 | Gets data between programs on two hosts | TCP, UDP |
| **Internet** | 3 | Gets packets between hosts across networks | IP, ICMP |
| **Link** | 1–2 | Gets frames across one physical network | Ethernet, Wi-Fi |

People still say "layer 7 attack" (meaning the application, like a flood of expensive HTTP requests) or "layer 2" (meaning the local network, like ARP spoofing), using OSI numbers.

## Encapsulation

Each layer wraps the data from the layer above with its own header:

1. Your browser writes an HTTP request (application).
2. TCP adds source and destination **ports** and **sequence numbers** (transport).
3. IP adds source and destination **IP addresses** and a **TTL** (internet).
4. Ethernet adds **MAC addresses** for the next hop on the local network (link).

Routers strip and rebuild the link layer at every hop, but leave the IP packet inside largely untouched (they decrement the TTL). Build one yourself below and watch the bytes. Every value, including the checksums, is computed for real.

:::widget packet-builder
{"proto": "tcp"}
:::

## What the headers tell defenders

- **IP addresses** say who is talking to whom, although source addresses can be spoofed when no reply is needed.
- **TTL** starts at a typical value (64 on Linux and macOS, 128 on Windows) and drops by one per router, so it hints at the sender's operating system and distance.
- **Ports** hint at the service: 443 is HTTPS, 22 SSH, 3389 RDP. Attackers sometimes run services on unusual ports to blend in.
- **TCP flags** reveal what's happening: a burst of SYNs with no follow-up looks like scanning or a SYN flood.
- **Sizes and timing** can betray data exfiltration or a malware beacon even when the content is encrypted.

:::callout key Metadata survives encryption
TLS hides the content of your traffic, but not who you talk to, when, how often or how much. Much of modern network detection works on exactly that metadata.
:::

:::quiz
Q: Which layer adds port numbers?
- Link
- Internet
+ Transport
- Application
E: TCP and UDP (transport) use ports to deliver data to the right program.

Q: A packet's TTL is 125 when it reaches you. What is the most likely starting value and operating system?
- 64, Linux
+ 128, Windows
- 255, network gear
E: 128 minus three router hops gives 125. Windows starts at 128.

Q: Why can't a router see the URL inside an HTTPS request?
+ The application data is encrypted by TLS; routers only need the IP header
- Routers delete URLs
- URLs are in the Ethernet header
- HTTPS doesn't use IP
E: TLS encrypts the HTTP request. Routers route on IP addresses and never need the content.
:::

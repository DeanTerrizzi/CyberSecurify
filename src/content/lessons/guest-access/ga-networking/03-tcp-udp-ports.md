---
id: tcp-udp-ports
title: TCP, UDP and Ports
summary: Connections versus datagrams, the three-way handshake and its flags, and the ports every analyst knows by heart.
minutes: 15
xp: 60
tags: tcp, udp, ports, handshake
---

IP gets packets to the right *machine*. The transport layer gets data to the right *program* on that machine, using **ports**, and decides how careful to be about it.

## TCP: reliable connections

**TCP** sets up a connection, numbers every byte, acknowledges what arrives and resends what's lost. Web traffic, SSH, email and file sharing all use it.

The connection starts with the **three-way handshake**:

1. Client → server: **SYN** ("let's talk; my sequence number is 1000").
2. Server → client: **SYN-ACK** ("OK; I acknowledge 1001; mine is 5000").
3. Client → server: **ACK** ("I acknowledge 5001").

Then data flows. **FIN** closes a connection politely; **RST** slams it shut (also what a closed port sends back to a SYN).

:::widget tcp-handshake
:::

Watch the half-open state in step two. A **SYN flood** sends huge numbers of spoofed SYNs and never answers, filling the server's queue so real clients can't connect. **SYN cookies** defend against it by not storing anything until the final ACK arrives.

## UDP: fire and forget

**UDP** just sends datagrams: no handshake, no acknowledgement, no resending. It is fast and simple, which suits DNS queries, voice and video, games and QUIC (the transport under HTTP/3). Because there's no handshake, a UDP source address is easy to spoof. That makes **reflection and amplification** attacks possible: send a small request "from" the victim's address to a server that replies with a much bigger answer, and the victim drowns.

## Ports

A port is a 16-bit number (0–65535). Ports below 1024 are **well-known** and need privileges to open on Linux. Some you should know without looking:

| Port | Service | Port | Service |
|---|---|---|---|
| 22 | SSH | 445 | SMB (Windows file sharing) |
| 25 | SMTP | 3389 | RDP (Remote Desktop) |
| 53 | DNS | 88 | Kerberos |
| 80 / 443 | HTTP / HTTPS | 389 / 636 | LDAP / LDAPS |
| 123 | NTP | 3306 / 5432 | MySQL / PostgreSQL |

Ports are a convention, not a law: anything can run on any port. A process listening on 443 might not be a web server at all.

:::callout interview Interview insight
"Walk me through the TCP handshake" and "TCP or UDP for DNS?" come up constantly. DNS mostly uses UDP 53, and falls back to TCP 53 for large answers and zone transfers. You can drill ports and event IDs in the Port & Protocol Sprint.
:::

:::quiz
Q: Which flags are set in the second packet of the TCP handshake?
- SYN only
+ SYN and ACK
- ACK only
- FIN and ACK
E: The server acknowledges the client's SYN and sends its own SYN in the same packet.

Q: What does a closed TCP port usually send back to a SYN?
+ RST
- SYN-ACK
- Nothing
- FIN
E: A closed port answers with a reset. No answer at all usually means a firewall dropped the packet ("filtered").

Q: Why are amplification attacks almost always built on UDP rather than TCP?
+ UDP has no handshake, so a spoofed source address still gets the reply sent to the victim
- UDP packets are larger
- TCP is encrypted
- UDP is faster to parse
E: With TCP, the handshake fails if the source is spoofed. UDP servers reply to whatever source address the request claims.

Q: What is the default port for RDP?
= 3389
E: Remote Desktop listens on TCP 3389, a favourite target for password spraying.
:::

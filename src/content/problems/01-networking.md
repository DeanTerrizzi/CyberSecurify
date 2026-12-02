---
topic: networking
---

:::problem
id: net-27-hosts
title: Usable hosts in a /27
difficulty: 1
tags: subnetting, ipv4
answer: 30
--- prompt
How many usable host addresses does a /27 IPv4 subnet provide?
--- hint
A /27 leaves 32 − 27 = 5 bits for hosts.
--- solution
$2^5 = 32$ addresses, minus the network address and the broadcast address: **30** usable hosts.
:::

:::problem
id: net-cidr-contains
title: Is it in the range?
difficulty: 2
tags: subnetting, cidr
--- prompt
A firewall rule allows `10.20.32.0/21`. Is `10.20.37.200` covered?
--- choices
+ Yes: a /21 starting at 10.20.32.0 covers 10.20.32.0 to 10.20.39.255
- No: a /21 only covers 10.20.32.0 to 10.20.32.255
- No: the third octet must be exactly 32
- Only if the rule also allows /24 networks
--- hint
A /21 leaves 3 bits of the third octet free: blocks of 8.
--- solution
A /21 spans $2^3 = 8$ values of the third octet. Starting at 32, that's 32–39, so the range is 10.20.32.0–10.20.39.255, which includes 10.20.37.200.
:::

:::problem
id: net-broadcast
title: Broadcast address
difficulty: 2
tags: subnetting, ipv4
--- prompt
What is the broadcast address of the subnet containing `192.168.10.77/26`?
--- choices
+ 192.168.10.127
- 192.168.10.255
- 192.168.10.63
- 192.168.10.79
--- hint
/26 subnets come in blocks of 64 addresses.
--- solution
The /26 blocks are .0–.63, .64–.127, .128–.191 and .192–.255. Address .77 is in .64–.127, so the broadcast address is **192.168.10.127**.
:::

:::problem
id: net-handshake
title: The second packet
difficulty: 1
tags: tcp, handshake
--- prompt
In a normal TCP three-way handshake, which flags are set in the **second** packet (sent by the server)?
--- choices
+ SYN and ACK
- SYN only
- ACK only
- FIN and ACK
--- solution
Client sends SYN, server replies **SYN-ACK**, client completes with ACK. A port scanner's "SYN scan" stops after seeing the SYN-ACK.
:::

:::problem
id: net-zone-transfer
title: Zone transfers
difficulty: 2
tags: dns, recon
--- prompt
A DNS zone transfer (AXFR), which an attacker may try against a misconfigured name server to list every hostname in a zone, normally runs over which transport?
--- choices
+ TCP port 53
- UDP port 53 only
- TCP port 853
- UDP port 5353
--- solution
Ordinary lookups mostly use UDP 53, but zone transfers use **TCP 53** because the responses are large. Name servers should only allow transfers to their secondaries.
:::

:::problem
id: net-ttl-os
title: Guess the OS from TTL
difficulty: 2
tags: ttl, fingerprinting
--- prompt
A packet arrives with a TTL of 117. Common default starting TTLs are 64 (Linux, macOS), 128 (Windows) and 255 (many network devices). What is the most likely sender?
--- choices
+ A Windows host about 11 hops away
- A Linux host 53 hops away
- A network device 138 hops away
- It's impossible to estimate anything from TTL
--- solution
The smallest default above 117 is 128, implying 11 hops: most likely **Windows**. Paths over 30 hops are rare, which rules out 64 and 255. Passive fingerprinting tools use exactly this reasoning, though it can be spoofed.
:::

:::problem
id: net-mss
title: Maximum TCP payload
difficulty: 2
tags: mtu, tcp, ip
answer: 1460
--- prompt
On standard Ethernet (MTU 1500 bytes), what is the largest TCP payload in one IPv4 packet, assuming 20-byte IP and TCP headers with no options?
--- solution
$1500 - 20 - 20 = $ **1460** bytes, the usual TCP maximum segment size on Ethernet.
:::

:::problem
id: net-ipv6-64s
title: IPv6 subnets
difficulty: 2
tags: ipv6, subnetting
answer: 65536
--- prompt
An organisation is assigned an IPv6 /48. How many /64 subnets can it create?
--- solution
$64 - 48 = 16$ subnet bits, so $2^{16} = $ **65,536** /64 networks. IPv6 scanning works very differently from IPv4 because each /64 alone has $2^{64}$ addresses.
:::

:::problem
id: net-401-403
title: 401 or 403?
difficulty: 1
tags: http
--- prompt
An API returns a status code meaning "you are authenticated, but not allowed to do this". Which code is correct?
--- choices
+ 403 Forbidden
- 401 Unauthorized
- 404 Not Found
- 500 Internal Server Error
--- solution
**403**: the server knows who you are and refuses. 401 (despite its name) means authentication is missing or invalid. Some APIs return 404 deliberately to avoid confirming that a resource exists.
:::

:::problem
id: net-nat-security
title: Is NAT a security control?
difficulty: 2
tags: nat, firewalls
--- prompt
Why isn't NAT a substitute for a firewall?
--- choices
+ It hides internal addresses as a side effect, but doesn't filter traffic by policy, inspect it, or stop outbound connections such as malware beacons
- NAT encrypts traffic, which firewalls can't inspect
- NAT only works with IPv6
- NAT blocks all inbound and outbound traffic
--- solution
NAT translates addresses. Its "protection" is incidental (unsolicited inbound packets have no mapping), and port forwards, UPnP and outbound-initiated connections bypass it entirely. Filtering is a firewall's job.
:::

:::problem
id: net-arp-layer
title: ARP spoofing
difficulty: 1
tags: arp, layer 2
--- prompt
ARP spoofing poisons the mapping between which two kinds of address?
--- choices
+ IPv4 addresses and MAC addresses on the local network
- Domain names and IP addresses
- Ports and processes
- Public and private IP addresses
--- solution
ARP maps **IP to MAC** on a local segment. Forged ARP replies let an attacker on the same network intercept traffic (man-in-the-middle). Defences include dynamic ARP inspection on switches.
:::

:::problem
id: net-port-3389
title: Which service?
difficulty: 1
tags: ports
--- prompt
Which service listens on TCP port 3389 by default, and appears in many ransomware intrusion reports when exposed to the internet?
--- choices
+ Remote Desktop Protocol (RDP)
- SMB
- LDAPS
- SSH
--- solution
**RDP** uses 3389. SMB is 445, LDAPS 636 and SSH 22.
:::

:::problem
id: net-split-22
title: Splitting a /22
difficulty: 2
tags: subnetting
answer: 8
--- prompt
How many /25 subnets fit in `10.0.0.0/22`?
--- solution
$2^{25-22} = 2^3 = $ **8** subnets of 128 addresses each.
:::

:::problem
id: net-tls13-open
title: Explain the TLS 1.3 handshake
difficulty: 3
tags: tls, interview
--- prompt
In an interview you're asked: "Walk me through a TLS 1.3 handshake, and tell me where an attacker could interfere." Outline your answer.
--- solution
- **ClientHello**: versions, cipher suites, a key share (ephemeral ECDHE, increasingly hybrid with ML-KEM), SNI.
- **ServerHello**: chosen parameters and the server's key share. Both sides derive handshake keys; everything after is encrypted.
- Server sends its **certificate chain**, a **CertificateVerify** signature over the transcript (proving key possession) and **Finished**.
- Client validates the chain (signatures to a trusted root, dates, hostname, revocation and transparency), checks the signature, sends **Finished**.
- Interference points: a forged or misissued certificate (only works if validation fails or a rogue root is trusted, as with interception proxies), downgrade attempts (blocked by transcript signatures and downgrade sentinels), stripping HTTPS before TLS starts (prevented by HSTS), and 0-RTT replay of early data.
:::

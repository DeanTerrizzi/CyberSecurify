---
id: ids-and-nsm
title: Intrusion Detection and Network Monitoring
summary: Signature and anomaly detection, writing IDS rules, network security monitoring with Zeek and flow data, and the limits encryption imposes.
minutes: 17
xp: 80
tags: ids, ips, suricata, zeek, network monitoring
---

Firewalls decide what may pass. **Intrusion detection systems (IDS)** watch what passes and raise alerts; **intrusion prevention systems (IPS)** sit inline and can block. **Network security monitoring (NSM)** is the broader practice of collecting network evidence so you can investigate later.

## Signatures and anomalies

- **Signature-based** detection matches known patterns: a byte string in an exploit, a known-bad domain, a malware's distinctive request. Precise for known threats, blind to new ones.
- **Anomaly-based** detection learns what's normal and flags deviations: a server suddenly uploading gigabytes at 3 a.m. Finds new things, at the cost of more false positives.

## Writing rules

**Suricata** and **Snort** use a similar rule language:

```
alert http any any -> $HOME_NET 80 (msg:"Possible SQL injection"; content:"union"; nocase; content:"select"; nocase; sid:1000001; rev:1;)
```

The header says which traffic to look at; the options say what to match. Writing good rules means balancing **false positives** (alerts on harmless traffic) against **false negatives** (missed attacks):

:::widget ids-rules
:::

## Network security monitoring

Even without alerts, recording what happened on the network is invaluable during an investigation:

- **Zeek** turns raw traffic into rich logs: every connection, DNS query, HTTP request, TLS certificate and file transfer.
- **Flow data** (NetFlow, IPFIX, cloud VPC flow logs) records who talked to whom, when and how much, cheaply and at scale.
- **Full packet capture** keeps everything, at a high storage cost, usually only at key points or for short windows.

## The encryption problem

Most traffic is now TLS-encrypted, so payload signatures see little. Defenders adapt by:

- inspecting **metadata**: destinations, certificate details, JA3/JA4-style TLS fingerprints, timing and volume;
- moving visibility to the **endpoint**, where data is decrypted (EDR);
- **TLS inspection** at a proxy for managed devices, with careful handling of privacy and certificate trust.

:::quiz
Q: What is the main weakness of purely signature-based detection?
+ It can't detect attacks it has no signature for
- It produces too many false positives
- It needs machine learning
- It only works on encrypted traffic
E: Signatures are precise for known threats and blind to novel ones.

Q: Which tool turns network traffic into structured logs of connections, DNS, HTTP and TLS details?
+ Zeek
- Nmap
- John the Ripper
- Burp Suite
E: Zeek is a network security monitoring platform.

Q: Most of your traffic is TLS-encrypted. Which still gives network defenders useful signals? (Select all that apply.)
+ Destinations, timing and volume of connections
+ TLS certificate details and client fingerprints
- The full contents of every HTTPS request
+ DNS queries
E: Content is hidden, but metadata, certificates and DNS remain powerful.
:::

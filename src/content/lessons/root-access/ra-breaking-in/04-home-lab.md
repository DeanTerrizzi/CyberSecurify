---
id: home-lab
title: Building a Home Lab
summary: A safe, legal place to practise attack and defence: hardware and hypervisors, three lab designs (offence, blue team, cloud), isolation rules, free training platforms, and planning the lab network.
minutes: 16
xp: 80
tags: careers, home lab, virtualization, practice, blue team, red team
---

A home lab is where you practise what you learn, safely and legally, and where much of your portfolio comes from. It doesn't need to be expensive.

## The basics

- **Hardware**: any reasonably modern computer with 16 GB of RAM (32 GB is comfortable) and an SSD. An old desktop or a second-hand mini PC works well as a dedicated lab host.
- **Hypervisor**: VirtualBox, VMware Workstation Pro (free for personal use since 2024), Hyper-V, Proxmox (for a dedicated machine) or UTM on Apple Silicon Macs.
- **Snapshots** before every risky step, so you can roll back in seconds.

## Three lab designs

1. **Offensive lab**: an attacker VM (Kali or Parrot) plus deliberately vulnerable targets: OWASP Juice Shop and DVWA for web, Metasploitable for services, and a small Active Directory (a domain controller plus a couple of clients, or a ready-made vulnerable AD lab).
2. **Blue-team lab**: Windows and Linux endpoints with **Sysmon** and good audit policies, shipping logs to a SIEM (Wazuh, Elastic, Security Onion or Splunk's free tier). Generate realistic attack telemetry with **Atomic Red Team** tests, then write and tune detections for it.
3. **Cloud lab**: a separate cloud account used only for learning, managed with infrastructure as code. **Set billing alerts and budgets first**, and tear everything down when you're done: forgotten resources and leaked keys can cost real money.

## Safety rules

- **Isolate** vulnerable VMs on host-only or internal networks; never expose them to the internet.
- Only attack systems you own or are explicitly allowed to test.
- Keep real malware for the dedicated, isolated analysis VM, never your everyday machine or host.
- Don't put real personal data or work credentials in the lab.

## Free practice platforms

- **PortSwigger Web Security Academy**: excellent, free web security labs.
- **TryHackMe** and **Hack The Box**: guided rooms and realistic machines.
- **OverTheWire** and **picoCTF**: Linux and CTF fundamentals.
- **CyberDefenders** and **Blue Team Labs Online**: investigation and DFIR challenges.
- This app's **CTF Arena** and labs.

:::exercise
id: lab-network
title: Plan the lab network
--- prompt
Write `lab_plan(base, segments)` that carves sequential `/24` subnets out of `base` (for example `"10.50.0.0/16"`) for each segment name in order, starting with the **second** /24 (the first is kept for the host and hypervisor). Return a list of `(segment, network, gateway)` where `network` is the subnet in CIDR form and `gateway` its first usable address. Raise `ValueError` if the base can't fit all the segments.
--- starter
import ipaddress

def lab_plan(base: str, segments: list) -> list:
    pass
--- solution
import ipaddress

def lab_plan(base: str, segments: list) -> list:
    subnets = list(ipaddress.ip_network(base).subnets(new_prefix=24))
    if len(segments) > len(subnets) - 1:
        raise ValueError("not enough address space")
    out = []
    for name, net in zip(segments, subnets[1:]):
        out.append((name, str(net), str(next(net.hosts()))))
    return out
--- tests
plan = lab_plan("10.50.0.0/16", ["attacker", "victims", "ad", "siem"])
assert plan == [
    ("attacker", "10.50.1.0/24", "10.50.1.1"),
    ("victims", "10.50.2.0/24", "10.50.2.1"),
    ("ad", "10.50.3.0/24", "10.50.3.1"),
    ("siem", "10.50.4.0/24", "10.50.4.1"),
], "One /24 per segment, skipping the first"
assert lab_plan("192.168.56.0/23", ["only"]) == [("only", "192.168.57.0/24", "192.168.57.1")]
try:
    lab_plan("192.168.56.0/23", ["a", "b"])
    raise AssertionError("A /23 holds only one spare /24")
except ValueError:
    pass
--- hint
`ipaddress.ip_network(base).subnets(new_prefix=24)` lists the /24s; skip the first, and `next(net.hosts())` gives the first usable address.
:::

:::quiz
Q: Why must deliberately vulnerable VMs stay on host-only or internal networks?
+ Exposed to the internet, they'd be compromised by real attackers and could be used against others
- They run faster that way
- Hypervisors require it
- It saves disk space
E: Isolation keeps your lab from becoming someone else's foothold.

Q: What should you do first when creating a cloud account for learning?
+ Set billing alerts and budgets, and use a separate account from anything important
- Create access keys for the root user
- Launch the largest instances to test performance
- Make storage public for convenience
E: Cost surprises and leaked keys are the main risks of cloud labs.

Q: What does Atomic Red Team help a blue-team lab do?
+ Generate realistic attack telemetry mapped to ATT&CK, to build and test detections
- Encrypt logs
- Patch systems automatically
- Replace the SIEM
E: You need attacks to detect; small, safe technique tests provide them.
:::

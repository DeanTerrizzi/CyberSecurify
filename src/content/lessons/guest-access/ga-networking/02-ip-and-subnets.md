---
id: ip-and-subnets
title: IP Addresses and Subnets
summary: IPv4 and IPv6 addresses, CIDR notation, private ranges and NAT, and how to work out a subnet in your head.
minutes: 16
xp: 70
tags: ipv4, ipv6, cidr, subnetting
---

Firewall rules, alert enrichment, network segmentation and incident scoping all start with the same question: *which addresses are we talking about?* That makes subnetting one of the most practical skills in the field.

## IPv4

An IPv4 address is 32 bits, written as four bytes in decimal: `192.168.10.77`. That allows about 4.3 billion addresses, which the world ran out of years ago.

A network is described with **CIDR notation**: `192.168.10.64/26` means "the first 26 bits are the network; the remaining 6 bits number the hosts". So the subnet holds $2^6 = 64$ addresses:

- the first, `192.168.10.64`, is the **network address**;
- the last, `192.168.10.127`, is the **broadcast address**;
- the 62 in between are usable for hosts.

The same thing as a **subnet mask** is `255.255.255.192`: 26 ones followed by 6 zeros.

:::widget subnet-calculator
{"ip": "192.168.10.77", "prefix": 26}
:::

## Ranges worth memorising

| Range | Meaning |
|---|---|
| `10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16` | **Private** (RFC 1918): never routed on the internet |
| `127.0.0.0/8` | **Loopback**: the machine itself |
| `169.254.0.0/16` | **Link-local**: what a host picks when DHCP fails; also the cloud metadata address `169.254.169.254` |
| `100.64.0.0/10` | Carrier-grade NAT |
| `192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24` | **Documentation** ranges, used in examples (including this app's) |

The `172.16.0.0/12` block runs from `172.16.0.0` to `172.31.255.255`. Addresses like `172.32.x.x` are public, a classic trick question.

## NAT

Home and office networks use private addresses and share one public address through **NAT** (network address translation). Your router rewrites the source address and port on the way out and remembers the mapping for the replies. Security side effect: unsolicited inbound connections have nowhere to go, which hides internal hosts. It is not a firewall, but it behaves a bit like one.

## IPv6

IPv6 addresses are 128 bits, written as eight groups of hex: `2001:db8:0:0:0:0:0:1`, shortened to `2001:db8::1`. There are enough for every device to have a globally unique address, so NAT is rarely needed. That's a reason security teams must firewall IPv6 deliberately: a host with a public IPv6 address may be directly reachable even when its IPv4 address hides behind NAT.

:::exercise
id: in-subnet
title: Is this IP in that subnet?
--- prompt
Write `ip_to_int(ip)` that converts a dotted IPv4 address to a 32-bit integer, and `in_subnet(ip, cidr)` that returns `True` if the address is inside a CIDR block such as `"10.0.0.0/8"`. Don't use the `ipaddress` module.
--- starter
def ip_to_int(ip: str) -> int:
    pass

def in_subnet(ip: str, cidr: str) -> bool:
    pass
--- solution
def ip_to_int(ip: str) -> int:
    a, b, c, d = (int(x) for x in ip.split("."))
    return (a << 24) | (b << 16) | (c << 8) | d

def in_subnet(ip: str, cidr: str) -> bool:
    net, bits = cidr.split("/")
    bits = int(bits)
    mask = (0xFFFFFFFF << (32 - bits)) & 0xFFFFFFFF if bits else 0
    return ip_to_int(ip) & mask == ip_to_int(net) & mask
--- tests
assert ip_to_int("0.0.0.1") == 1, "0.0.0.1 is 1"
assert ip_to_int("1.0.0.0") == 16777216, "The first byte is worth 2**24"
assert ip_to_int("192.168.10.77") == 3232238157, "Check 192.168.10.77"
assert in_subnet("192.168.10.77", "192.168.10.64/26"), "77 is between 64 and 127"
assert not in_subnet("192.168.10.130", "192.168.10.64/26"), "130 is outside 64–127"
assert in_subnet("172.31.255.10", "172.16.0.0/12"), "172.31.x.x is inside 172.16.0.0/12"
assert not in_subnet("172.32.0.1", "172.16.0.0/12"), "172.32.x.x is public"
assert in_subnet("8.8.8.8", "0.0.0.0/0"), "/0 matches everything"
assert in_subnet("10.1.2.3", "10.1.2.3/32") and not in_subnet("10.1.2.4", "10.1.2.3/32"), "/32 matches exactly one address"
--- hint
Build the mask by shifting 32 ones left by `32 - bits` and keeping the low 32 bits. An address is inside if `address & mask == network & mask`.
:::

:::quiz
Q: How many usable host addresses are in a /28?
= 14
E: 2^(32−28) = 16 addresses, minus the network and broadcast addresses.

Q: Which of these addresses is private? (Select all that apply.)
+ 10.4.4.4
+ 172.20.1.9
+ 192.168.0.12
- 172.33.0.1
E: The private blocks are 10/8, 172.16/12 (172.16–172.31) and 192.168/16.

Q: A server's IPv4 address is behind NAT, but it also has a global IPv6 address and no IPv6 firewall rules. What is the risk?
+ It may be directly reachable from the internet over IPv6
- None, NAT protects it
- IPv6 is always encrypted
E: NAT only hides IPv4. Unfiltered IPv6 can expose the host directly.
:::

---
id: soc-and-siem
title: Inside a Security Operations Centre
summary: What a SOC does all day, how a SIEM turns logs into alerts, which log sources matter, and hunting through logs with queries.
minutes: 18
xp: 100
tags: soc, siem, logs, detection, sql
---

A **security operations centre (SOC)** is the team that watches an organisation's systems for attacks and responds when one is found. In large companies it runs around the clock; in smaller ones it may be a couple of people, or an outsourced managed detection and response (MDR) provider.

## The flow of a SOC

1. **Collect** logs and telemetry: endpoints (EDR), identity, email, network, cloud and key applications.
2. **Detect**: rules, analytics and threat intelligence turn events into **alerts**.
3. **Triage**: decide quickly whether each alert is a real problem, harmless or a false alarm.
4. **Investigate** the real ones: scope, timeline, root cause.
5. **Respond**: contain, eradicate, recover (with the incident-response team).
6. **Improve**: tune noisy detections, add missing ones, feed lessons back.

Teams are often tiered: tier 1 triages, tier 2 investigates, tier 3 hunts and engineers detections. That ladder is changing fast: AI tools now draft a lot of tier-1 triage, so new analysts are expected to investigate and check machine verdicts sooner (next lesson).

## The SIEM

A **SIEM** (security information and event management) system ingests logs from everywhere, normalises them, and lets you search, correlate and alert. Splunk, Microsoft Sentinel, Elastic, Google SecOps and others each have their own query language (SPL, KQL, ES|QL…), but the moves are always the same: filter, group, count, sort, join, pivot.

Log sources that pay off most:

| Source | Answers |
|---|---|
| Identity provider and domain controllers | Who logged in, from where, with which factors? |
| EDR | Which processes ran, with what command lines and parents? |
| DNS and proxy | Where did machines try to connect? |
| Email security | What arrived, what was clicked? |
| Cloud audit logs | Who changed what in the cloud account? |
| Firewall and VPN | What entered and left the network? |

Practise the core move, querying logs, with real SQL:

:::widget log-hunting
:::

## Use cases and noise

A **detection use case** is a specific thing you want to catch ("password spraying against VPN"). Each needs data, logic, a severity and a response playbook. Too many noisy rules produce **alert fatigue**, where real attacks hide among thousands of false alarms, which is why tuning is a permanent part of the job.

:::exercise
id: brute-then-success
title: Brute force followed by success
--- prompt
Events are dicts with `user`, `src`, `result` (`"FAIL"` or `"SUCCESS"`) in time order. Write `brute_then_success(events, threshold)` that returns a sorted list of `(src, user)` pairs where a success happened **after at least `threshold` failures** from that source against that user. This is one of the highest-value alerts in identity security.
--- starter
def brute_then_success(events: list, threshold: int) -> list:
    pass
--- solution
def brute_then_success(events: list, threshold: int) -> list:
    fails = {}
    hits = set()
    for e in events:
        key = (e["src"], e["user"])
        if e["result"] == "FAIL":
            fails[key] = fails.get(key, 0) + 1
        elif e["result"] == "SUCCESS" and fails.get(key, 0) >= threshold:
            hits.add(key)
    return sorted(hits)
--- tests
ev = [{"user": "deploy", "src": "203.0.113.45", "result": "FAIL"}] * 40 + [{"user": "deploy", "src": "203.0.113.45", "result": "SUCCESS"}]
ev += [{"user": "alice", "src": "10.0.0.23", "result": "FAIL"}, {"user": "alice", "src": "10.0.0.23", "result": "SUCCESS"}]
ev += [{"user": "bob", "src": "198.51.100.8", "result": "SUCCESS"}] + [{"user": "bob", "src": "198.51.100.8", "result": "FAIL"}] * 10
assert brute_then_success(ev, 10) == [("203.0.113.45", "deploy")], "Only the success that came after many failures"
assert brute_then_success(ev, 1) == [("10.0.0.23", "alice"), ("203.0.113.45", "deploy")], "Bob's success came before his failures"
--- hint
Walk the events in order, counting failures per (source, user). When a success arrives, check whether the count so far meets the threshold.
:::

:::quiz
Q: Which log source best answers "which process launched PowerShell on this laptop, and with what arguments?"
+ EDR (endpoint detection and response) telemetry
- Firewall logs
- Email gateway logs
- DHCP logs
E: Endpoint telemetry records process creation, parents and command lines.

Q: What is alert fatigue?
+ Analysts overwhelmed by noisy alerts start missing or dismissing real ones
- A SIEM running out of disk space
- Analysts working night shifts
- An attacker flooding the network
E: Noise is a security risk in itself; tuning detections is part of the job.

Q: What is the core job of a SIEM?
+ Collect and normalise logs from many sources so they can be searched, correlated and alerted on
- Block malware on endpoints
- Encrypt network traffic
- Scan for vulnerabilities
E: The SIEM is the analyst's central place to see and search everything.
:::

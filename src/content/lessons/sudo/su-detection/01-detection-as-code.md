---
id: detection-as-code
title: Detection Engineering and Detection as Code
summary: The detection lifecycle from hypothesis to retirement, treating rules like software with version control and tests, and what makes a detection good.
minutes: 18
xp: 110
tags: detection engineering, detection as code, siem, testing, att&ck
---

**Detection engineering** is building and maintaining the logic that turns raw telemetry into alerts worth a human's time. It's one of the fastest-growing security specialisms because it sits where the SOC's pain is: too many bad alerts, and too little coverage of what attackers actually do.

## The detection lifecycle

1. **Requirement**: a threat worth detecting, often an ATT&CK technique used by groups that target you, a gap from an incident, or a red-team finding.
2. **Research**: how does the technique work, and what traces does it leave? Which **data source** records them, and do you actually collect it?
3. **Write the logic**, preferring behaviour that's hard for attackers to change over brittle indicators.
4. **Test**: does it fire on the real technique (emulate it, for example with Atomic Red Team tests)? How often does it fire on months of normal data?
5. **Deploy** with metadata: severity, ATT&CK mapping, owner, and a **runbook** telling the analyst what to check.
6. **Monitor and tune**: track precision and volume; fix noisy rules fast.
7. **Retire** rules that no longer earn their keep.

## Detection as code

Treat rules like software:

- Rules live in **version control**, written in a portable format such as **Sigma** or the SIEM's own language.
- Changes go through **peer review** in pull requests.
- **CI pipelines** validate syntax, convert rules for each platform, and run **unit tests**: sample events the rule must match, and benign look-alikes it must not.
- Deployment is automated, so production always matches the repository.

This gives you history (why was this rule changed?), quality control, and the confidence to change detections quickly.

:::exercise
id: lsass-detection
title: A tested credential-dumping detection
--- prompt
Credential dumpers read the memory of `lsass.exe`. Sysmon event 10 (ProcessAccess) records this, with `SourceImage`, `TargetImage` and `GrantedAccess` (a hex string such as `"0x1010"`). Write `detect(event, allowlist)` that returns `True` when the target's file name is `lsass.exe` (any folder, any case), the granted access includes the **PROCESS_VM_READ** right (bit `0x10`), and the source image is not in `allowlist` (compared case-insensitively).
--- starter
def detect(event: dict, allowlist: set) -> bool:
    pass
--- solution
def detect(event: dict, allowlist: set) -> bool:
    target = event.get("TargetImage", "").replace("/", "\\").split("\\")[-1].lower()
    if target != "lsass.exe":
        return False
    access = int(event.get("GrantedAccess", "0x0"), 16)
    if not access & 0x10:
        return False
    return event.get("SourceImage", "").lower() not in {a.lower() for a in allowlist}
--- tests
allow = {r"C:\Program Files\EDR\agent.exe"}
mimikatz = {"SourceImage": r"C:\Users\pat\Downloads\m.exe", "TargetImage": r"C:\Windows\system32\lsass.exe", "GrantedAccess": "0x1010"}
assert detect(mimikatz, allow), "True positive: memory read of lsass by an unknown tool"
assert not detect({**mimikatz, "SourceImage": r"c:\program files\edr\AGENT.EXE"}, allow), "The allowlisted EDR agent, in any case"
assert not detect({**mimikatz, "GrantedAccess": "0x1000"}, allow), "PROCESS_QUERY_LIMITED_INFORMATION alone can't read memory"
assert not detect({**mimikatz, "TargetImage": r"C:\Windows\explorer.exe"}, allow), "Other targets are out of scope"
assert detect({**mimikatz, "TargetImage": r"C:\WINDOWS\System32\LSASS.EXE", "GrantedAccess": "0x1fffff"}, allow), "Full access includes VM_READ"
--- hint
Take the last path component of `TargetImage` and lower-case it. Parse `GrantedAccess` with `int(value, 16)` and test the bit with `& 0x10`.
:::

## What makes a detection good

- **Precision**: when it fires, it's usually worth looking at.
- **Recall and robustness**: it catches the technique however it's performed, not just one tool's default settings.
- **Context**: the alert carries what the analyst needs (user, host, parent process, related events).
- **Actionability**: a runbook says what to do next.
- **Cost**: query performance and data volume matter at scale.

:::callout interview Interview insight
"Walk me through building a detection for X" is a standard detection-engineering question. Use the lifecycle: the technique, the data source, the logic, how you'd test true and false positives, and how you'd tune it.
:::

:::quiz
Q: What is the main benefit of unit tests for detection rules?
+ They prove a rule still fires on the attack and stays quiet on known benign look-alikes after every change
- They make the SIEM faster
- They replace analysts
- They encrypt the rules
E: Tests catch regressions before a broken rule silently stops detecting anything.

Q: Why prefer detecting the behaviour "process reads lsass memory" over the hash of one dumping tool?
+ Attackers can trivially change hashes, but most credential dumping still has to read lsass memory
- Hashes are illegal to use
- Behaviour detections never need tuning
- Hashes don't work on Windows
E: Target what's expensive for the attacker to change.

Q: What should every deployed detection have alongside its logic?
+ A severity, an owner, an ATT&CK mapping and a runbook for analysts
- A marketing name
- A logo
- Nothing else
E: Metadata makes alerts actionable and rules maintainable.
:::

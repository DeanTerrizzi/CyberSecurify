---
id: ai-in-security-operations
title: AI in Security Operations
summary: Where AI already helps defenders, how attackers use it too, measuring whether a tool's confidence deserves trust, and what it means for security careers.
minutes: 18
xp: 110
tags: ai, soc, detection, careers, calibration, governance
---

AI is changing security work from both sides at once: defenders gain speed and reach, and attackers gain scale and polish. This lesson closes the Sudo track by looking at how to use AI well in security operations, and how to judge whether it deserves trust.

## Where defenders use AI

- **Triage and investigation**: summarising alerts, gathering context, drafting verdicts (see Triage Alongside AI).
- **Query and detection writing**: turning a question into KQL or SPL, drafting Sigma rules, explaining unfamiliar log fields.
- **Code and configuration review**: spotting vulnerable patterns, explaining risky infrastructure changes.
- **Malware and script analysis**: deobfuscating and explaining scripts, summarising reverse-engineering findings.
- **Threat intelligence**: summarising reports and extracting indicators and TTPs.
- **Vulnerability discovery**: AI-assisted fuzzing and code analysis have found real bugs. Google's Big Sleep project reported an exploitable SQLite flaw in 2024, and DARPA's AI Cyber Challenge (2023–2025) had autonomous systems find and patch bugs in open-source software.

## How attackers use it

- **Phishing and fraud at scale**: fluent, personalised lures in any language.
- **Deepfakes**: in 2024 an employee of the engineering firm Arup in Hong Kong was tricked into transferring about US\$25 million after a video call with deepfaked "colleagues". Verification procedures (call-backs on known numbers, multi-person approval) matter more than ever.
- **Faster reconnaissance and exploit development**, and attacks on AI systems themselves (previous lessons).

## Trust, but measure

An AI tool's stated confidence is only useful if it's **calibrated**: when it says 90%, it should be right about 90% of the time. Measure it on cases with known outcomes:

- **Precision and recall** of its verdicts (Triage Alongside AI).
- **Calibration**: group predictions by confidence and compare confidence with actual accuracy. **Expected calibration error (ECE)** summarises the gap: the average, weighted by how many predictions fall in each group, of |accuracy − confidence|.
- **Drift**: re-measure after model updates and as attacks change.

:::exercise
id: calibration-ece
title: Is the AI's confidence trustworthy?
--- prompt
`preds` is a list of `(confidence, correct)` pairs from an AI triage tool (confidence between 0 and 1, correct a bool). Write `ece(preds, bins)` that splits [0, 1] into `bins` equal-width bins (a confidence of exactly 1.0 goes in the last bin), and returns the expected calibration error: the sum over non-empty bins of (bin size ÷ total) × |accuracy in bin − mean confidence in bin|.
--- starter
def ece(preds: list, bins: int) -> float:
    pass
--- solution
def ece(preds: list, bins: int) -> float:
    groups = [[] for _ in range(bins)]
    for conf, correct in preds:
        idx = min(int(conf * bins), bins - 1)
        groups[idx].append((conf, correct))
    total = len(preds)
    err = 0.0
    for g in groups:
        if not g:
            continue
        acc = sum(1 for _, c in g if c) / len(g)
        mean_conf = sum(c for c, _ in g) / len(g)
        err += len(g) / total * abs(acc - mean_conf)
    return err
--- tests
calibrated = [(0.9, True)] * 9 + [(0.9, False)] + [(0.6, True)] * 6 + [(0.6, False)] * 4
assert abs(ece(calibrated, 10)) < 1e-9, "Right 90% of the time at 0.9 and 60% at 0.6: perfectly calibrated"
overconfident = [(0.95, True)] * 6 + [(0.95, False)] * 4
assert abs(ece(overconfident, 10) - 0.35) < 1e-9, "Says 95%, is right 60% of the time"
mixed = [(1.0, True), (1.0, False), (0.05, False), (0.05, False)]
assert abs(ece(mixed, 10) - (0.5 * 0.5 + 0.5 * 0.05)) < 1e-9, "Confidence 1.0 belongs in the last bin"
--- hint
Bin index is `min(int(conf * bins), bins - 1)`. For each non-empty bin, compute accuracy and mean confidence, then weight the absolute gap by the bin's share of predictions.
:::

## Governance

Organisations need rules for AI use in security work: which tools are approved, what data may be sent to them, who reviews AI-generated detections and code, how agents' actions are logged, and who is accountable when an AI-assisted decision is wrong. Frameworks such as the **NIST AI Risk Management Framework** (Govern, Map, Measure, Manage) and **ISO/IEC 42001** (AI management systems) give structure, and the EU AI Act adds legal obligations for some uses.

:::callout key What this means for your career
The tasks most exposed to automation are repetitive ones: first-pass triage, routine queries, boilerplate reports. The skills rising in value are judgment (investigating, deciding, explaining), engineering (detections, automation, secure systems) and **securing and supervising AI itself**. The Job Market Radar tracks these shifts with each release.
:::

:::quiz
Q: An AI tool says "95% confident" on 100 alerts and is right on 60. What's wrong?
+ It's overconfident (poorly calibrated), so its confidence shouldn't be trusted at face value
- Nothing: 60% is good enough
- It's underconfident
- It has perfect calibration
E: Calibration compares stated confidence with actual accuracy.

Q: Which control best defends against deepfake CEO payment requests?
+ Out-of-band verification on known numbers and multi-person approval for payments
- Better spam filters only
- Asking the caller to blink
- Faster payment processing
E: Process controls don't depend on spotting the fake.

Q: Which skill is likely to grow in value as AI automates routine SOC work?
+ Investigating end to end and supervising AI verdicts
- Manually closing duplicate alerts
- Copying indicators between tools
- Formatting reports by hand
E: Judgment and engineering skills are rising; repetitive tasks are shrinking.
:::

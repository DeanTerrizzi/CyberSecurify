---
id: triage-with-ai
title: Triage Alongside AI
summary: A repeatable triage method, how AI assistants are changing SOC work, and how to check a machine's verdict instead of rubber-stamping it.
minutes: 18
xp: 100
tags: soc, triage, ai, investigation, careers
---

Triage is deciding, quickly and defensibly, what an alert is and what happens next. In 2026 that work is changing fast: many SOCs now have AI assistants that summarise alerts, pull enrichment and draft a verdict. The analyst's value is moving from *processing* alerts to *judging* them, including judging the AI. This lesson gives you a method for both.

## A triage method

For every alert, answer four questions, in order:

1. **What exactly happened?** Read the raw evidence, not just the alert title: the log lines, the process tree, the email headers.
2. **Is it expected here?** Context decides. Is there a change ticket? Is this the security team's scanner? Is the user travelling? Is this host a malware-analysis VM?
3. **What else would be true if it were malicious?** Then go and check. A real phishing click should be followed by a sign-in from a new location or a new inbox rule; a real C2 beacon has a process behind it.
4. **What's the call, and what's next?** Escalate (real or likely compromise), close as benign (real but expected), or close as a false positive and fix the rule. Write down *why* in two or three sentences, so the next analyst understands your reasoning.

## Working with an AI assistant

AI triage tools are genuinely useful: they're fast, never tired, and good at collecting context. They also make confident mistakes, especially when:

- the evidence looks like a known pattern but the context differs (an approved PsExec deployment versus an attacker's PsExec);
- a signal that sounds reassuring is irrelevant (an email that passes SPF, DKIM and DMARC can still come from a compromised supplier);
- the attacker deliberately feeds the tool misleading text (prompt injection hidden in an email or a filename).

So treat an AI verdict as a **hypothesis**:

- Check the evidence it cites actually says what it claims.
- Look for the evidence it *didn't* mention.
- Be most careful when it's confident and the stakes are high.
- Record when you overruled it, and why. That feedback is how these tools (and the team's trust in them) improve.

Practise on a full shift in the **Alert Triage Desk** (Interview Prep), where the simulated assistant is wrong about half the time.

## Measuring the machine

Teams decide how far to trust an AI assistant by measuring it against cases where the truth is known, using the same metrics as any detector: **precision** (of the things it called malicious, how many were?) and **recall** (of the real attacks, how many did it catch?). A tool with high precision but low recall quietly closes real attacks; one with high recall but low precision just moves the noise around.

:::exercise
id: score-ai-triage
title: Score an AI triage assistant
--- prompt
`verdicts` and `truth` are equal-length lists of `"malicious"` or `"benign"`. Write `score(verdicts, truth)` that returns a dict with `precision` and `recall` for the `"malicious"` class (as floats; use 0.0 when undefined) and `missed`, the number of real attacks the assistant called benign.
--- starter
def score(verdicts: list, truth: list) -> dict:
    pass
--- solution
def score(verdicts: list, truth: list) -> dict:
    tp = sum(v == "malicious" and t == "malicious" for v, t in zip(verdicts, truth))
    fp = sum(v == "malicious" and t == "benign" for v, t in zip(verdicts, truth))
    fn = sum(v == "benign" and t == "malicious" for v, t in zip(verdicts, truth))
    precision = tp / (tp + fp) if tp + fp else 0.0
    recall = tp / (tp + fn) if tp + fn else 0.0
    return {"precision": precision, "recall": recall, "missed": fn}
--- tests
truth    = ["malicious", "benign", "malicious", "benign", "benign", "malicious", "benign", "benign"]
verdicts = ["malicious", "malicious", "benign", "benign", "benign", "malicious", "benign", "malicious"]
r = score(verdicts, truth)
assert abs(r["precision"] - 0.5) < 1e-9, "2 of the 4 'malicious' calls were right"
assert abs(r["recall"] - 2 / 3) < 1e-9, "It caught 2 of the 3 real attacks"
assert r["missed"] == 1, "One real attack was called benign"
assert score(["benign"] * 3, ["benign"] * 3) == {"precision": 0.0, "recall": 0.0, "missed": 0}, "No positives at all: report 0.0, not an error"
--- hint
Count true positives, false positives and false negatives for the "malicious" class, then precision = TP / (TP + FP) and recall = TP / (TP + FN), guarding against division by zero.
:::

:::callout key The job is shifting, not disappearing
Routine tier-1 work is the most exposed to automation, but someone still has to decide, investigate and answer for the outcome. Analysts who can supervise AI tools, investigate end to end and write detections are the ones in demand. The Job Market Radar tracks how this is moving.
:::

:::quiz
Q: The AI assistant marks a sign-in "benign: user approved MFA on their registered device". You see 13 denied pushes before the approval at 1 a.m. What do you do?
+ Escalate: the pattern is MFA fatigue, whatever the assistant concluded
- Close it: the assistant is confident
- Close it as a false positive
E: The evidence the assistant summarised is consistent with a fatigue attack. Read the raw events.

Q: An assistant has high precision but low recall for malicious alerts. What's the risk?
+ It quietly closes real attacks as benign
- It escalates too many harmless alerts
- It runs too slowly
- Nothing: high precision is all that matters
E: Low recall means misses: real attacks marked benign.

Q: Why record when and why you overruled an AI verdict?
+ It feeds back into improving the tool and calibrating how much the team trusts it
- To blame the vendor
- It's required by GDPR
- To slow down the queue
E: Disagreements are the most valuable training and evaluation data.
:::

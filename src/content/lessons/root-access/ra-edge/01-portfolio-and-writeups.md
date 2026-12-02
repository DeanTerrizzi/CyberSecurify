---
id: portfolio-and-writeups
title: Portfolios and Write-Ups
summary: Building public evidence of your skills: what to publish, how to structure a write-up, what never to publish, and turning this app's labs and exercises into portfolio pieces.
minutes: 14
xp: 70
tags: careers, portfolio, writing, github, ctf
---

In a competitive market, **evidence beats claims**. A hiring manager who can read your detection rules, your incident write-up or your tool's code learns more in five minutes than from any list of keywords.

## What counts as evidence

- **Projects on GitHub**: a small tool you use (a log parser, a scanner, an enrichment script), detection rules with tests, infrastructure as code for a hardened environment, a home-lab build documented end to end.
- **Write-ups**: CTF challenges, retired lab machines, home-lab investigations, a vulnerability you found and disclosed responsibly.
- **Contributions**: fixes and documentation for open-source security tools; community detection rules (Sigma, YARA).
- **Talks and posts**: a lightning talk at a local BSides, a blog post explaining a technique clearly.
- **Recognition**: CVEs, bug bounty acknowledgements, CTF rankings.

## Anatomy of a strong write-up

1. **Context**: what was the target or goal, and why it's interesting.
2. **Approach**: what you tried, including dead ends. Showing your reasoning is the point.
3. **Findings**: the evidence, with commands, queries or code.
4. **Defence**: how it could be detected or prevented. This turns an offensive write-up into something every security team values.
5. **What you learned**.

Short and clear beats long and padded. Diagrams and well-chosen screenshots help.

## What never to publish

- Anything from an employer or client: data, configurations, internal names, findings.
- Write-ups of **active** machines or challenges where the platform forbids it.
- Working exploits for vulnerabilities that aren't patched or disclosed yet.
- Real personal data, credentials or secrets (scan your repositories for secrets before publishing).

## Using this app

The labs and exercises here make good starting points: rebuild an exercise as a real tool (the beacon detector against your own home-lab traffic, the Sigma matcher against real Sysmon logs), write up a CTF Arena challenge with the detection side added, or turn the incident in the shell lab into a full incident report.

:::quiz
Q: What turns an offensive CTF write-up into something defenders value too?
+ A section on how the attack could be detected or prevented
- More screenshots
- Longer explanations of the tools
- Hiding the solution
E: Showing both sides demonstrates broader understanding.

Q: Which of these is safe to publish?
+ A write-up of a retired training machine, following the platform's rules
- A finding from your employer's internal penetration test
- An exploit for an unpatched, undisclosed vulnerability
- Logs containing customer IP addresses
E: Respect employers, platforms, disclosure and privacy.

Q: Why include dead ends in a write-up?
+ They show your reasoning process, which is what employers are assessing
- To make it longer
- They're required by GitHub
- They hide the real answer
E: Process is the skill; the flag is just the proof.
:::

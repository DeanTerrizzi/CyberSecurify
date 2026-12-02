---
id: phishing-analysis
title: Phishing Analysis for the SOC
summary: Investigating a reported phish end to end: headers, SPF, DKIM and DMARC, links and attachments, scoping who clicked, and cleanup.
minutes: 17
xp: 90
tags: phishing, email security, spf, dkim, dmarc, soc
---

User-reported phishing is one of the most common items in a SOC queue. A good analyst can work one end to end in minutes: verdict, scope, cleanup.

## Read the headers

Headers record the email's real journey; the display name records only what the sender wanted you to see.

- **Received** lines, read bottom to top, show each server that handled the message.
- **Return-Path** is the envelope sender, where bounces go.
- **Authentication-Results** shows what the receiving server concluded:
  - **SPF**: was the sending server allowed to send for the envelope domain?
  - **DKIM**: did the message carry a valid cryptographic signature from the signing domain?
  - **DMARC**: does the visible From domain align with an SPF or DKIM pass, and what does the domain owner want done with failures (`p=none`, `quarantine` or `reject`)?
- A **Reply-To** that differs from From is a common business-email-compromise tell.

:::widget phishing-analyzer
:::

## Links and attachments

Check where links really point (the visible text can say anything). Look up domains for age and reputation; a domain registered yesterday is suspicious. Detonate attachments in a **sandbox**, never on your own machine, and look up hashes in threat intelligence.

## Scope and clean up

A verdict isn't the end. For a malicious email:

1. **Find every recipient** (search the mail platform by sender, subject and URL).
2. **Find who clicked or replied** (proxy, DNS and email logs) and who entered credentials.
3. **Purge** the message from all mailboxes, and **block** the sender, domain and URLs.
4. For anyone who entered credentials: reset passwords, **revoke sessions and tokens**, check for new MFA methods and inbox rules.
5. Tell the reporter thank you, which keeps reports coming.

:::exercise
id: parse-auth-results
title: Read an Authentication-Results header
--- prompt
Write `auth_results(header)` that extracts the SPF, DKIM and DMARC verdicts from an `Authentication-Results` header value and returns a dict like `{"spf": "pass", "dkim": "none", "dmarc": "fail"}`. Missing mechanisms should be `"missing"`. Matching is case-insensitive; return lower-case values.
--- starter
import re

def auth_results(header: str) -> dict:
    pass
--- solution
import re

def auth_results(header: str) -> dict:
    out = {}
    for mech in ("spf", "dkim", "dmarc"):
        m = re.search(rf"\b{mech}\s*=\s*([a-z]+)", header, re.IGNORECASE)
        out[mech] = m.group(1).lower() if m else "missing"
    return out
--- tests
h1 = "mx.larkspur.example; spf=fail smtp.mailfrom=larkspur-labs.co; dkim=none; dmarc=fail header.from=larkspur-labs.co"
assert auth_results(h1) == {"spf": "fail", "dkim": "none", "dmarc": "fail"}, "A failing phish"
h2 = "mx.larkspur.example; SPF=Pass smtp.mailfrom=hr.larkspur.example; DKIM=pass header.d=larkspur.example; DMARC=pass header.from=larkspur.example"
assert auth_results(h2) == {"spf": "pass", "dkim": "pass", "dmarc": "pass"}, "Case-insensitive"
assert auth_results("mx.example; spf=softfail smtp.mailfrom=x.example") == {"spf": "softfail", "dkim": "missing", "dmarc": "missing"}, "Report missing mechanisms"
--- hint
A regex like `\bspf\s*=\s*([a-z]+)` with `re.IGNORECASE` captures each verdict.
:::

:::quiz
Q: An email shows From: "CEO" <ceo@larkspur.example> but Reply-To: ceo.private@mailbox.example. Why does that matter?
+ Replies would go to an outside address controlled by someone else, a common BEC tactic
- It means the email is encrypted
- It's normal for executives
- It proves the email is legitimate
E: The visible sender and the reply destination differ: replies go to the attacker.

Q: What does DMARC add on top of SPF and DKIM?
+ It checks that the visible From domain aligns with a passing SPF or DKIM, and publishes the domain owner's policy for failures
- It encrypts the email
- It scans attachments
- It replaces SPF
E: Alignment with the From header is what stops simple spoofing of your domain.

Q: Three employees entered their passwords on a phishing page. Which steps are needed? (Select all that apply.)
+ Reset their passwords
+ Revoke their active sessions and tokens
+ Check for new MFA methods and inbox rules on their accounts
- Nothing, if they have MFA
E: Proxy phishing can steal sessions despite MFA, and attackers often add persistence like inbox rules.
:::

---
id: disclosure-and-research
title: Disclosure and the Research Career
summary: Coordinated vulnerability disclosure, deadlines and safe harbour, bug bounties, security.txt, writing advisories, research ethics, and building a research track record.
minutes: 19
xp: 130
tags: vulnerability disclosure, bug bounty, ethics, security.txt, careers, research
---

Finding a vulnerability is half the job. What happens next decides whether users are protected, whether the researcher is thanked or threatened, and whether the work builds a career.

## Coordinated vulnerability disclosure

The norm today is **coordinated vulnerability disclosure (CVD)**: report privately to the vendor, give them time to fix, then publish details so defenders can act.

- **Deadlines** keep vendors honest. Google Project Zero's policy is a 90-day deadline, with 30 more days after a patch before full details, so users have time to update.
- Find the right contact: a **`security.txt`** file (RFC 9116) at `/.well-known/security.txt`, a vulnerability disclosure policy (VDP), a bug bounty programme, or a coordinator such as a national CERT when the vendor is unresponsive.
- Standards describe the vendor's side: ISO/IEC 29147 (disclosure) and ISO/IEC 30111 (handling).
- Vendors request **CVE IDs** through a CNA; your advisory should name the affected versions, impact, fix and credit.

## Legal footing

Laws against unauthorised access predate security research norms. Mitigating steps: follow programme scopes exactly, use **safe-harbour** policies where offered, avoid accessing more data than needed to prove impact, never keep or share personal data you stumble on, and never use findings as leverage for payment (that's extortion). In the US, the Justice Department announced in 2022 that it would not prosecute good-faith security research under the federal anti-hacking law; other countries differ, and civil claims are still possible.

## Bug bounties

Platforms such as HackerOne, Bugcrowd and Intigriti, and vendors' own programmes, pay for valid findings within a scope. Read the rules (what's in scope, what's banned, how duplicates are handled), prove impact clearly, and write reproducible reports. Quality matters more than ever: open-source maintainers have complained publicly about floods of low-quality, AI-generated "vulnerability" reports. **Verify every finding yourself before reporting.**

## Building a research track record

- Publish: write-ups, advisories, conference talks (BSides events are welcoming first venues), and open-source tools.
- Earn CVE credits and bounty acknowledgements.
- Specialise (browsers, mobile, cloud, embedded, AI systems) and go deep.
- Collaborate, and credit others generously.

:::exercise
id: security-txt
title: Validate a security.txt file
--- prompt
Write `check_security_txt(text, today)` that parses an RFC 9116 `security.txt` file (lines of `Field: value`; lines starting with `#` and blank lines are ignored; field names are case-insensitive) and returns `(fields, problems)`. `fields` maps lower-cased field names to **lists** of values. `problems` is a sorted list containing any of:

- `"missing contact"` if there's no `Contact` field;
- `"bad contact"` if any `Contact` value doesn't start with `mailto:`, `https://` or `tel:`;
- `"missing expires"` or `"multiple expires"` unless there's exactly one `Expires`;
- `"expired"` if the `Expires` date (its first 10 characters, an ISO date) is before `today`;
- `"expires too far"` if it's more than 365 days after `today`.
--- starter
from datetime import date

def check_security_txt(text: str, today: str) -> tuple:
    pass
--- solution
from datetime import date

def check_security_txt(text: str, today: str) -> tuple:
    fields = {}
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith("#") or ":" not in line:
            continue
        name, value = line.split(":", 1)
        fields.setdefault(name.strip().lower(), []).append(value.strip())
    problems = []
    contacts = fields.get("contact", [])
    if not contacts:
        problems.append("missing contact")
    elif any(not c.startswith(("mailto:", "https://", "tel:")) for c in contacts):
        problems.append("bad contact")
    expires = fields.get("expires", [])
    if not expires:
        problems.append("missing expires")
    elif len(expires) > 1:
        problems.append("multiple expires")
    else:
        days = (date.fromisoformat(expires[0][:10]) - date.fromisoformat(today)).days
        if days < 0:
            problems.append("expired")
        elif days > 365:
            problems.append("expires too far")
    return fields, sorted(problems)
--- tests
good = """# Larkspur security contacts
Contact: mailto:security@larkspur.example
Contact: https://larkspur.example/security/report
Expires: 2027-06-30T23:59:59Z
Policy: https://larkspur.example/security/policy
Preferred-Languages: en, de
"""
fields, problems = check_security_txt(good, "2026-12-01")
assert problems == [], "A valid file"
assert fields["contact"] == ["mailto:security@larkspur.example", "https://larkspur.example/security/report"], "Multiple contacts are kept in order"
assert fields["preferred-languages"] == ["en, de"]
bad = "contact: security@larkspur.example\nExpires: 2026-01-01T00:00:00Z\n"
assert check_security_txt(bad, "2026-12-01")[1] == ["bad contact", "expired"], "Contacts must be URIs; this file has expired"
assert check_security_txt("Policy: https://x.example\n", "2026-12-01")[1] == ["missing contact", "missing expires"]
assert check_security_txt("Contact: tel:+1-201-555-0123\nExpires: 2028-12-31T00:00:00Z\n", "2026-12-01")[1] == ["expires too far"]
assert check_security_txt("Contact: mailto:a@b.example\nExpires: 2027-01-01T00:00:00Z\nExpires: 2027-02-01T00:00:00Z\n", "2026-12-01")[1] == ["multiple expires"]
--- hint
Split each line on the first colon only (`line.split(":", 1)`), because values such as URLs contain colons. Collect values in lists per lower-cased field name, then run the checks.
:::

:::quiz
Q: What is coordinated vulnerability disclosure?
+ Reporting privately to the vendor, allowing time for a fix, then publishing so defenders can act
- Publishing immediately on social media
- Selling the vulnerability to the highest bidder
- Never telling anyone
E: CVD balances users' protection with the vendor's need for time.

Q: While testing within a bounty scope, you find a database of customer records. What should you do?
+ Stop, access no more than needed to demonstrate the issue, report it promptly and delete anything you retrieved
- Download it all as proof
- Ask for payment before reporting
- Share it with other researchers
E: Prove impact minimally; exposure of personal data must be handled with great care.

Q: Where should a website publish its security contact details for researchers?
+ In /.well-known/security.txt (RFC 9116)
- In robots.txt
- In a cookie
- In the HTML title
E: security.txt makes the right contact easy to find.
:::

---
id: shared-responsibility
title: Cloud Security and Shared Responsibility
summary: What the provider secures and what you do, why misconfiguration and stolen credentials dominate cloud breaches, and the guardrails that prevent them.
minutes: 17
xp: 100
tags: cloud security, shared responsibility, aws, azure, misconfiguration, cspm
---

Cloud providers secure their data centres, hardware and core services better than almost any customer could. But cloud breaches keep happening, and the cause is almost always on the customer's side of the line.

## Who secures what

| | IaaS (virtual machines) | PaaS (managed databases, functions) | SaaS (email, CRM) |
|---|---|---|---|
| Physical, hardware, hypervisor | Provider | Provider | Provider |
| Operating system and patching | **You** | Provider | Provider |
| Application and runtime | **You** | **You** (your code) | Provider |
| Configuration, network rules | **You** | **You** | **You** (settings) |
| Identities and access | **You** | **You** | **You** |
| Your data | **You** | **You** | **You** |

Whatever the service model, **identity, access, configuration and data are always yours**.

## How cloud breaches actually happen

- **Misconfiguration**: storage buckets readable by anyone, databases open to the internet, logging switched off, overly permissive network rules.
- **Stolen or leaked credentials**: access keys committed to public code repositories, passwords harvested by infostealer malware. In 2024, attackers used credentials stolen by infostealers to access the Snowflake accounts of about 165 organisations that hadn't enforced MFA.
- **Over-privileged identities**: one compromised role with `*` permissions gives away the whole account.
- **Vulnerable workloads**: an unpatched web app on a VM, then SSRF to the metadata service for credentials (the 2019 Capital One breach).

## Guardrails

- **Account structure**: separate accounts or subscriptions for production, development and security tooling, managed centrally (AWS Organizations, Azure management groups, GCP folders).
- **Preventive policies** that no one in an account can override: AWS service control policies, Azure Policy and GCP organisation policies (for example, "no public buckets" or "only these regions").
- **Secure defaults**: AWS now blocks public access on new S3 buckets by default; keep it that way.
- **Posture management (CSPM)** continuously checks configurations against benchmarks such as the CIS Benchmarks; **CNAPP** platforms combine this with workload and identity risk.
- **Central logging** of every account into a separate, locked-down security account.

:::exercise
id: public-buckets
title: Find the public buckets
--- prompt
Buckets are dicts with `name`, `block_public_access` (bool), `acl_grants` (a list of grantee names) and `policy` (a list of statements with `Effect`, `Principal` and optionally `Condition`). Write `public_buckets(buckets)` that returns the sorted names of buckets that are public: block-public-access is **off**, and either an ACL grants `AllUsers` or `AuthenticatedUsers` (any AWS account in the world), or a policy statement has `Effect` `Allow`, `Principal` `"*"` and **no** `Condition`.
--- starter
def public_buckets(buckets: list) -> list:
    pass
--- solution
def public_buckets(buckets: list) -> list:
    out = []
    for b in buckets:
        if b["block_public_access"]:
            continue
        acl_public = any(g in ("AllUsers", "AuthenticatedUsers") for g in b.get("acl_grants", []))
        policy_public = any(st.get("Effect") == "Allow" and st.get("Principal") == "*" and not st.get("Condition") for st in b.get("policy", []))
        if acl_public or policy_public:
            out.append(b["name"])
    return sorted(out)
--- tests
buckets = [
    {"name": "larkspur-website", "block_public_access": False, "acl_grants": [], "policy": [{"Effect": "Allow", "Principal": "*", "Action": "s3:GetObject"}]},
    {"name": "larkspur-backups", "block_public_access": True, "acl_grants": ["AllUsers"], "policy": []},
    {"name": "larkspur-logs", "block_public_access": False, "acl_grants": ["AuthenticatedUsers"], "policy": []},
    {"name": "larkspur-partner-drop", "block_public_access": False, "acl_grants": [], "policy": [{"Effect": "Allow", "Principal": "*", "Condition": {"StringEquals": {"aws:PrincipalOrgID": "o-larkspur"}}}]},
    {"name": "larkspur-data", "block_public_access": False, "acl_grants": ["123456789012"], "policy": [{"Effect": "Deny", "Principal": "*"}]},
]
assert public_buckets(buckets) == ["larkspur-logs", "larkspur-website"], "The website bucket and the AuthenticatedUsers grant are public"
--- hint
Skip buckets with block-public-access on. Check the ACL grantees, then look for an Allow statement with Principal "*" and no Condition.
:::

:::quiz
Q: In a SaaS application such as a cloud CRM, which is still the customer's responsibility?
+ Who has access and how it's configured
- Patching the servers
- Physical data centre security
- The hypervisor
E: Identity, access, configuration and data are always yours.

Q: Why is an S3 ACL grant to "AuthenticatedUsers" effectively public?
+ It means any AWS account holder anywhere, not just your organisation's users
- It only means your IAM users
- It requires MFA
- It's the same as private
E: Anyone can create an AWS account in minutes.

Q: What did the 2024 attacks on Snowflake customer accounts mainly exploit?
+ Credentials stolen by infostealer malware, on accounts without MFA
- A zero-day in Snowflake's encryption
- A hardware flaw
- DNS hijacking
E: Valid credentials and missing MFA, not a platform vulnerability.
:::

---
id: infrastructure-as-code
title: Infrastructure as Code and Policy as Code
summary: Why defining infrastructure in code is a security win, the secrets and state-file traps, scanning plans before they're applied, and catching drift.
minutes: 16
xp: 100
tags: infrastructure as code, terraform, policy as code, opa, cloud security
---

**Infrastructure as code (IaC)** describes servers, networks, permissions and cloud services in files (Terraform or OpenTofu, CloudFormation, Bicep, Pulumi) that are reviewed and applied by pipelines. For security teams, that's a gift: infrastructure becomes something you can read, review, test and scan **before** it exists.

## Security wins

- **Review**: every firewall rule and IAM change goes through a pull request with a diff.
- **Consistency**: hardened modules (a "secure S3 bucket", a "standard VPC") are reused everywhere instead of hand-built differently each time.
- **Repeatability**: rebuild an environment from code after an incident.
- **History**: version control shows who changed what, and why.

## The traps

- **Secrets in code**: passwords and keys committed to the repository. Use a secrets manager and reference secrets at runtime.
- **State files**: Terraform state records the real attributes of resources, often including **secrets in plain text**. Store it in a locked-down, encrypted backend with tight access and versioning.
- **All-powerful pipelines**: the CI job that applies infrastructure usually holds admin rights, so protect it like production: protected branches, required reviews, short-lived credentials via OIDC.
- **Copy-paste insecurity**: one permissive example module spreads across hundreds of repositories.
- **Drift**: someone "temporarily" opens a port in the console, and the code no longer describes reality. Detect drift by comparing the planned state with what's deployed.

## Policy as code

Write guardrails as executable rules and run them on every plan:

- **Scanners** with built-in checks (Checkov, Trivy) catch common misconfigurations.
- **Policy engines** such as Open Policy Agent (Rego) with Conftest, or HashiCorp Sentinel, express organisation-specific rules ("databases must not be public", "all buckets must be encrypted", "only approved regions").
- Run them in CI on the **plan** (what will change), block high-risk violations, and allow documented exceptions.

:::exercise
id: open-ingress
title: Scan for internet-exposed admin ports
--- prompt
Resources are dicts like Terraform security groups: `type`, `name` and `ingress`, a list of rules with `from_port`, `to_port`, `cidr_blocks` and optionally `ipv6_cidr_blocks`. Write `exposed(resources)` that returns a sorted list of `(name, port)` for every port in `SENSITIVE` that is open to the whole internet (`0.0.0.0/0` or `::/0`) by an ingress rule whose port range covers it. Only check resources of type `aws_security_group`. Each (name, port) appears once.
--- starter
SENSITIVE = [22, 3389, 3306, 5432, 6379, 9200, 27017]

def exposed(resources: list) -> list:
    pass
--- solution
SENSITIVE = [22, 3389, 3306, 5432, 6379, 9200, 27017]

def exposed(resources: list) -> list:
    found = set()
    for r in resources:
        if r.get("type") != "aws_security_group":
            continue
        for rule in r.get("ingress", []):
            world = "0.0.0.0/0" in rule.get("cidr_blocks", []) or "::/0" in rule.get("ipv6_cidr_blocks", [])
            if not world:
                continue
            for port in SENSITIVE:
                if rule["from_port"] <= port <= rule["to_port"]:
                    found.add((r["name"], port))
    return sorted(found)
--- tests
res = [
    {"type": "aws_security_group", "name": "web", "ingress": [{"from_port": 443, "to_port": 443, "cidr_blocks": ["0.0.0.0/0"]}, {"from_port": 22, "to_port": 22, "cidr_blocks": ["10.0.0.0/8"]}]},
    {"type": "aws_security_group", "name": "bastion", "ingress": [{"from_port": 22, "to_port": 22, "cidr_blocks": [], "ipv6_cidr_blocks": ["::/0"]}]},
    {"type": "aws_security_group", "name": "legacy", "ingress": [{"from_port": 0, "to_port": 65535, "cidr_blocks": ["0.0.0.0/0"]}, {"from_port": 3306, "to_port": 3306, "cidr_blocks": ["0.0.0.0/0"]}]},
    {"type": "aws_s3_bucket", "name": "logs"},
]
got = exposed(res)
assert ("web", 443) not in got and ("web", 22) not in got, "HTTPS isn't sensitive here, and SSH is internal only"
assert ("bastion", 22) in got, "IPv6 ::/0 counts as the whole internet"
assert [p for n, p in got if n == "legacy"] == sorted(SENSITIVE), "An all-ports rule exposes every sensitive port, each listed once"
assert len(got) == 1 + len(SENSITIVE), "Nothing else"
--- hint
For each world-open rule, check every sensitive port against `from_port <= port <= to_port`. A set removes duplicates.
:::

:::quiz
Q: Why must Terraform state files be protected carefully?
+ They can contain secrets and full resource details in plain text
- They're executable
- They're needed to log in to the cloud console
- They contain the source code of applications
E: Treat state like a secrets store: encrypted backend, tight access.

Q: What is configuration drift?
+ Deployed infrastructure no longer matching what the code describes, often after manual changes
- Code that runs slowly
- Servers moving between regions
- Policies that expire
E: Drift reintroduces exactly the risks code review was meant to catch.

Q: When is the best time to catch a public database with policy as code?
+ In CI, on the plan, before it's applied
- After an attacker finds it
- During the annual audit
- When the bill arrives
E: Shift the check left to before the resource exists.
:::

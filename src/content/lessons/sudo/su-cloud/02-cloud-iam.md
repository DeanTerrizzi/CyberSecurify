---
id: cloud-iam
title: Cloud Identity and Access Management
summary: Users, roles and temporary credentials, how AWS evaluates policies, least privilege in practice, and the IAM misconfigurations attackers use to escalate.
minutes: 20
xp: 120
tags: cloud security, iam, aws, least privilege, privilege escalation
---

In the cloud, identity is the perimeter. Every API call is authorised by IAM, so IAM mistakes are the most direct route to a full account compromise, and IAM skills are among the most valued in cloud security roles.

## Identities

- **Human users** should sign in through central **single sign-on** with MFA, getting short-lived credentials, not long-lived passwords and keys per cloud account.
- **Roles** are identities without permanent credentials: users, services and workloads **assume** them and receive temporary credentials from the security token service (STS).
- **Workloads** (VMs, functions, Kubernetes pods) should get role credentials automatically from the platform, never hard-coded access keys.
- Azure (Entra ID with Azure RBAC) and Google Cloud (IAM with service accounts) use different names for the same ideas.

## How AWS decides

For a request within one account, AWS evaluates all applicable policies:

1. By default, everything is **denied** (implicit deny).
2. An **explicit Deny** in any applicable policy wins, always.
3. Otherwise, an **Allow** in an identity-based or resource-based policy permits the request.
4. **Guardrails** cap the maximum: service control policies (organisation-wide), permission boundaries and session policies must also allow the action.

Policies match actions and resources with wildcards (`s3:Get*`, `arn:aws:s3:::reports/*`). Action names are case-insensitive; resource ARNs are case-sensitive. **Conditions** add context: require MFA, restrict source IPs or VPCs, or allow only principals from your organisation.

:::widget iam-policy
:::

:::exercise
id: iam-decide
title: Evaluate an IAM policy
--- prompt
Statements are dicts with `Effect` (`Allow` or `Deny`), and `Action` and `Resource` (each a string or list of strings, with `*` and `?` wildcards). Write `decide(statements, action, resource)` that returns `"ExplicitDeny"`, `"Allow"` or `"ImplicitDeny"` using AWS's logic: any matching Deny wins, then any matching Allow, otherwise implicit deny. Match actions **case-insensitively** and resources **case-sensitively**.
--- starter
from fnmatch import fnmatchcase

def decide(statements: list, action: str, resource: str) -> str:
    pass
--- solution
from fnmatch import fnmatchcase

def _list(x):
    return x if isinstance(x, list) else [x]

def _matches(st, action, resource):
    act = any(fnmatchcase(action.lower(), a.lower()) for a in _list(st["Action"]))
    res = any(fnmatchcase(resource, r) for r in _list(st["Resource"]))
    return act and res

def decide(statements: list, action: str, resource: str) -> str:
    hits = [st for st in statements if _matches(st, action, resource)]
    if any(st["Effect"] == "Deny" for st in hits):
        return "ExplicitDeny"
    if any(st["Effect"] == "Allow" for st in hits):
        return "Allow"
    return "ImplicitDeny"
--- tests
policy = [
    {"Effect": "Allow", "Action": ["s3:Get*", "s3:List*"], "Resource": ["arn:aws:s3:::reports", "arn:aws:s3:::reports/*"]},
    {"Effect": "Allow", "Action": "s3:PutObject", "Resource": "arn:aws:s3:::reports/drafts/*"},
    {"Effect": "Deny", "Action": "s3:*", "Resource": "arn:aws:s3:::reports/hr/*"},
]
assert decide(policy, "s3:GetObject", "arn:aws:s3:::reports/q4.pdf") == "Allow"
assert decide(policy, "S3:getobject", "arn:aws:s3:::reports/q4.pdf") == "Allow", "Actions are case-insensitive"
assert decide(policy, "s3:GetObject", "arn:aws:s3:::Reports/q4.pdf") == "ImplicitDeny", "Resources are case-sensitive"
assert decide(policy, "s3:GetObject", "arn:aws:s3:::reports/hr/salaries.csv") == "ExplicitDeny", "The Deny wins over the Allow"
assert decide(policy, "s3:PutObject", "arn:aws:s3:::reports/q4.pdf") == "ImplicitDeny", "Writes only to drafts"
assert decide(policy, "s3:PutObject", "arn:aws:s3:::reports/drafts/q1.docx") == "Allow"
assert decide(policy, "ec2:RunInstances", "*") == "ImplicitDeny", "Nothing allows EC2"
--- hint
`fnmatchcase(value, pattern)` handles `*` and `?`. Lower-case both sides for actions only. Collect matching statements, then check for Deny before Allow.
:::

## Least privilege, practically

Nobody writes perfect policies up front. Start from managed policies for a role's job, then **tighten using evidence**: access analysers and last-accessed data show which permissions are actually used. Avoid `"Action": "*"` and `"Resource": "*"` together, and review trust policies (who may assume a role) as carefully as permission policies.

## How attackers escalate through IAM

- `iam:PassRole` plus the right to launch compute (`ec2:RunInstances`, `lambda:CreateFunction`): start a workload that runs with a more powerful role.
- `iam:CreatePolicyVersion`, `iam:AttachUserPolicy` or `iam:PutUserPolicy`: grant yourself more permissions.
- `iam:CreateAccessKey` on another user: become them.
- `sts:AssumeRole` into roles with over-broad trust policies, including cross-account trust to the wrong account.

Treat these permissions as administrative, whatever the policy is called.

:::quiz
Q: A policy allows s3:* on a bucket, and another applicable policy denies s3:DeleteObject. What happens to a delete request?
+ It's denied: an explicit Deny always wins
- It's allowed: the Allow is broader
- It depends on which policy was written first
- AWS asks the user
E: Explicit Deny overrides any Allow.

Q: Why is iam:PassRole dangerous when combined with lambda:CreateFunction?
+ You can create a function that runs with a more privileged role and act through it
- It lets you delete the account
- It disables MFA
- It isn't dangerous
E: PassRole lets you hand a role to a service you control.

Q: What is the best way to give an EC2 application access to S3?
+ Attach an IAM role to the instance so it receives temporary credentials automatically
- Put an access key in the application's config file
- Make the bucket public
- Use the root account's keys
E: Roles provide short-lived credentials without secrets in code.
:::

---
id: authorization-models
title: Authorization Models and Least Privilege
summary: RBAC, ABAC and relationship-based access, the identity lifecycle, privileged access management, and why access creep happens.
minutes: 16
xp: 80
tags: authorization, rbac, abac, least privilege, iam
---

Authentication tells you who someone is. **Authorization** decides what they may do, and it's where most access problems actually live.

## Models

- **Discretionary access control (DAC)**: owners decide who can access their resources (file permissions on your laptop).
- **Mandatory access control (MAC)**: a central policy with labels decides, and users can't override it (classified systems, SELinux).
- **Role-based access control (RBAC)**: permissions attach to **roles** ("payroll clerk"), and users get roles. Simple to audit, and the most common model in business systems.
- **Attribute-based access control (ABAC)**: rules over attributes of the user, the resource and the context ("managers may approve expenses in their own department during business hours from a managed device"). Flexible, harder to reason about.
- **Relationship-based access control (ReBAC)**: permissions follow relationships ("you can edit documents in folders shared with your team"), as used by large collaboration platforms.

## The identity lifecycle

Most access problems come from people changing jobs, not attackers:

- **Joiner**: provision exactly what the role needs.
- **Mover**: remove old access when someone changes team. Skip this and people accumulate permissions over the years (**access creep**).
- **Leaver**: disable accounts promptly. Former employees' active accounts are a classic audit finding and a real risk.

**Access reviews** (managers periodically confirming who should keep access) catch what the processes miss.

## Privileged access

Admin rights deserve special handling, usually called **privileged access management (PAM)**:

- Separate admin accounts from everyday accounts, so reading email never runs with admin rights.
- **Just-in-time** elevation: grant admin rights for an approved task and remove them automatically afterwards.
- Vault and rotate shared credentials; record privileged sessions.

:::exercise
id: rbac-check
title: A role-based access check
--- prompt
`roles` maps role names to sets of permissions like `"invoice:read"`. A permission of `"invoice:*"` grants every action on that resource, and `"*"` grants everything. Write `is_allowed(user_roles, roles, permission)` that returns whether any of the user's roles grants the permission. Unknown roles grant nothing (fail closed).
--- starter
def is_allowed(user_roles: list, roles: dict, permission: str) -> bool:
    pass
--- solution
def is_allowed(user_roles: list, roles: dict, permission: str) -> bool:
    resource = permission.split(":", 1)[0]
    for r in user_roles:
        perms = roles.get(r, set())
        if "*" in perms or permission in perms or f"{resource}:*" in perms:
            return True
    return False
--- tests
roles = {
    "clerk": {"invoice:read", "invoice:create"},
    "approver": {"invoice:read", "invoice:approve"},
    "auditor": {"invoice:*", "report:read"},
    "admin": {"*"},
}
assert is_allowed(["clerk"], roles, "invoice:create"), "Clerks create invoices"
assert not is_allowed(["clerk"], roles, "invoice:approve"), "Clerks can't approve (separation of duties)"
assert is_allowed(["clerk", "approver"], roles, "invoice:approve"), "Any role may grant it"
assert is_allowed(["auditor"], roles, "invoice:delete"), "invoice:* covers every invoice action"
assert not is_allowed(["auditor"], roles, "report:delete"), "report:read doesn't grant delete"
assert is_allowed(["admin"], roles, "anything:at_all"), "* grants everything"
assert not is_allowed(["ghost-role"], roles, "invoice:read"), "Unknown roles grant nothing"
assert not is_allowed([], roles, "invoice:read"), "No roles, no access"
--- hint
Split off the resource (`"invoice"` from `"invoice:read"`), then check each role for the exact permission, `resource:*` or `*`. Use `roles.get(role, set())` so unknown roles fail closed.
:::

:::quiz
Q: An analyst moved from finance to marketing two years ago and still has access to the payroll system. What is this called?
+ Access creep, from a missing mover process
- Privilege escalation by an attacker
- Separation of duties
- Just-in-time access
E: Mover processes should remove old access; periodic access reviews catch what they miss.

Q: "Managers may approve expenses only for their own department, from a managed device." Which model expresses this most naturally?
- DAC
+ ABAC
- RBAC alone
- MAC
E: The rule depends on attributes of the user, the resource and the context.

Q: Why give administrators a separate admin account?
+ Everyday activity like email and browsing then never runs with admin privileges
- It's required by every law
- It makes passwords shorter
- It hides admins from attackers
E: Phishing the everyday account then doesn't yield admin rights directly.
:::

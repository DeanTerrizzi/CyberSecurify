---
id: api-security
title: API Security
summary: Why APIs are now the main web attack surface, the OWASP API Security Top 10, object- and property-level authorisation, GraphQL pitfalls, and inventory.
minutes: 21
xp: 140
tags: api security, owasp, bola, mass assignment, graphql
---

Modern applications are mostly APIs: the web front end, the mobile app and partner integrations all call the same endpoints. APIs expose business logic and data directly, without a user interface to hide behind, and attackers simply call them with modified requests.

## The OWASP API Security Top 10 (2023)

1. **Broken Object Level Authorization (BOLA)**: changing an ID to reach someone else's object.
2. **Broken Authentication**: weak token handling, credential stuffing, missing rate limits on login.
3. **Broken Object Property Level Authorization**: reading properties you shouldn't see (excessive data exposure) or **writing** properties you shouldn't set (mass assignment).
4. **Unrestricted Resource Consumption**: no limits on request rates, page sizes, upload sizes or expensive operations.
5. **Broken Function Level Authorization**: ordinary users calling admin functions.
6. **Unrestricted Access to Sensitive Business Flows**: automating purchases, sign-ups or bookings at scale.
7. **Server-Side Request Forgery**.
8. **Security Misconfiguration**.
9. **Improper Inventory Management**: forgotten old versions (`/v1/`), debug endpoints and undocumented "shadow" APIs.
10. **Unsafe Consumption of APIs**: trusting data from third-party APIs too much.

## Property-level authorisation

APIs often serialise whole database objects. Two failure modes follow:

- **Excessive data exposure**: the response includes `password_hash`, internal flags or other users' details, and the front end merely hides them.
- **Mass assignment**: the update endpoint copies every field from the request body into the object, so a user adds `"role": "admin"` or `"credit_limit": 1000000` to an innocent profile update.

The fix is explicit allowlists, per role, for both what may be read and what may be written, rather than relying on the client to behave.

## GraphQL pitfalls

GraphQL gives clients a query language, which adds its own risks: **introspection** revealing the whole schema in production, **deeply nested or huge queries** that exhaust the server, **aliases and batching** that turn one request into thousands of login attempts, and **field-level authorisation** that must be enforced in every resolver, not just at the entry point.

:::exercise
id: property-authz
title: Property-level authorisation
--- prompt
Write `apply_patch(record, patch, role)` returning `(updated, rejected)`: a **new** dict with only the fields from `patch` that `role` may write (per `WRITABLE`), and the sorted list of rejected field names. Unknown roles may write nothing. Then write `view(record, role)` returning a copy without the fields in `NEVER_RETURNED`, and without `HIDDEN_FROM_USERS` unless `role` is `"admin"`.
--- starter
WRITABLE = {
    "user": {"display_name", "email", "avatar_url"},
    "admin": {"display_name", "email", "avatar_url", "role", "credit_limit"},
}
NEVER_RETURNED = {"password_hash", "mfa_secret"}
HIDDEN_FROM_USERS = {"credit_limit", "risk_score"}

def apply_patch(record: dict, patch: dict, role: str) -> tuple:
    pass

def view(record: dict, role: str) -> dict:
    pass
--- solution
WRITABLE = {
    "user": {"display_name", "email", "avatar_url"},
    "admin": {"display_name", "email", "avatar_url", "role", "credit_limit"},
}
NEVER_RETURNED = {"password_hash", "mfa_secret"}
HIDDEN_FROM_USERS = {"credit_limit", "risk_score"}

def apply_patch(record: dict, patch: dict, role: str) -> tuple:
    allowed = WRITABLE.get(role, set())
    updated = dict(record)
    rejected = []
    for k, v in patch.items():
        if k in allowed:
            updated[k] = v
        else:
            rejected.append(k)
    return updated, sorted(rejected)

def view(record: dict, role: str) -> dict:
    hidden = set(NEVER_RETURNED)
    if role != "admin":
        hidden |= HIDDEN_FROM_USERS
    return {k: v for k, v in record.items() if k not in hidden}
--- tests
rec = {"id": 41, "display_name": "Pat", "email": "pat@larkspur.example", "role": "user", "credit_limit": 500, "risk_score": 12, "password_hash": "$argon2id$...", "mfa_secret": "JBSWY3DP"}
new, rej = apply_patch(rec, {"display_name": "Pat K", "role": "admin", "credit_limit": 1000000}, "user")
assert new["display_name"] == "Pat K" and new["role"] == "user" and new["credit_limit"] == 500, "Mass assignment blocked"
assert rej == ["credit_limit", "role"], "Rejected fields are reported"
assert rec["display_name"] == "Pat", "The original record is not modified"
new2, rej2 = apply_patch(rec, {"credit_limit": 750}, "admin")
assert new2["credit_limit"] == 750 and rej2 == []
assert apply_patch(rec, {"email": "x@evil.example"}, "guest") == (rec, ["email"]), "Unknown roles write nothing"
v = view(rec, "user")
assert "password_hash" not in v and "mfa_secret" not in v and "credit_limit" not in v and v["display_name"] == "Pat"
va = view(rec, "admin")
assert va["credit_limit"] == 500 and va["risk_score"] == 12 and "password_hash" not in va, "Admins see business fields, never secrets"
--- hint
Copy the record with `dict(record)` before changing it. Look up the role's writable set with `.get(role, set())`.
:::

:::quiz
Q: A mobile app hides a user's date of birth, but the API response includes it. Which API risk is this?
+ Broken Object Property Level Authorization (excessive data exposure)
- Unrestricted Resource Consumption
- Security Misconfiguration
- SSRF
E: Never rely on the client to hide data; filter responses on the server.

Q: An old /v1/ API without rate limiting still works after /v2/ added protections. Which risk is this?
+ Improper Inventory Management
- BOLA
- Mass assignment
- Unsafe Consumption of APIs
E: Forgotten versions and shadow APIs keep old weaknesses alive.

Q: How can GraphQL aliases be abused?
+ Many operations (such as login attempts) are packed into one request, bypassing per-request rate limits
- They disable HTTPS
- They reveal passwords
- They're harmless
E: Rate-limit by operation and cost, not just by HTTP request.
:::

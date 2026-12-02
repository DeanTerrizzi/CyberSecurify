---
id: cloud-detection
title: Detecting Attacks in the Cloud
summary: Control-plane audit logs, the API calls attackers make after stealing credentials, managed threat detection, and responding to a leaked access key.
minutes: 18
xp: 110
tags: cloud security, cloudtrail, detection, incident response, aws
---

Cloud attacks look different from on-premises ones. There's often no malware at all: an attacker with stolen credentials simply calls the same APIs your engineers use. Detection therefore centres on **audit logs of the control plane**: who called which API, from where, and whether it succeeded.

## The logs that matter

- **AWS CloudTrail**: every management API call (and optionally data events such as S3 object reads). Enable an organisation-wide trail into a separate, locked-down logging account.
- **Azure**: the Activity log (resource changes) and **Entra ID sign-in and audit logs** (identity).
- **Google Cloud**: Cloud Audit Logs (admin activity, data access).
- Plus network flow logs, DNS logs, load balancer and WAF logs, and the SaaS audit logs of identity providers, email and collaboration platforms.

## What attackers do with stolen credentials

| Goal | Typical API calls (AWS) |
|---|---|
| Find out who they are | `GetCallerIdentity`, followed by many `List*`/`Describe*` calls, often with `AccessDenied` errors |
| Persist | `CreateUser`, `CreateAccessKey`, `CreateLoginProfile`, new role trust |
| Escalate | `AttachUserPolicy`, `PutUserPolicy`, `CreatePolicyVersion`, `PassRole` |
| Blind defenders | `StopLogging`, `DeleteTrail`, `DeleteDetector`, `DeleteFlowLogs` |
| Steal | `GetSecretValue`, `GetObject` in bulk, snapshot sharing (`ModifySnapshotAttribute`) |
| Make money | `RunInstances` with large GPU instances in unusual regions (cryptomining) |
| Extort | Deleting backups, scheduling KMS key deletion |

Managed services such as **Amazon GuardDuty**, **Microsoft Defender for Cloud** and **Google Security Command Center** detect many of these patterns out of the box; your own detections add organisation-specific context.

:::exercise
id: cloudtrail-alerts
title: CloudTrail detections
--- prompt
Events are CloudTrail-like dicts with `eventTime`, `eventName`, `arn` (the caller), optional `errorCode`, optional `mfa` (for `ConsoleLogin`: `"Yes"` or `"No"`) and optional `targetUser` (for `CreateAccessKey`). Write `alerts(events, deny_threshold)` returning a sorted list of `(eventTime, rule)` tuples:

- `"defense-impairment"` for `StopLogging`, `DeleteTrail` or `DeleteDetector`;
- `"console-no-mfa"` for a `ConsoleLogin` with `mfa` `"No"`;
- `"key-for-other-user"` for a `CreateAccessKey` whose `targetUser` isn't the user at the end of the caller's ARN (after the last `/`);
- `"enumeration"` once per caller, at the time of their `deny_threshold`-th `AccessDenied` error (events are in time order).
--- starter
def alerts(events: list, deny_threshold: int) -> list:
    pass
--- solution
def alerts(events: list, deny_threshold: int) -> list:
    out = []
    denies = {}
    for e in events:
        name, t, arn = e["eventName"], e["eventTime"], e["arn"]
        if name in ("StopLogging", "DeleteTrail", "DeleteDetector"):
            out.append((t, "defense-impairment"))
        if name == "ConsoleLogin" and e.get("mfa") == "No":
            out.append((t, "console-no-mfa"))
        if name == "CreateAccessKey" and e.get("targetUser") and e["targetUser"] != arn.split("/")[-1]:
            out.append((t, "key-for-other-user"))
        if e.get("errorCode") == "AccessDenied":
            denies[arn] = denies.get(arn, 0) + 1
            if denies[arn] == deny_threshold:
                out.append((t, "enumeration"))
    return sorted(out)
--- tests
dev = "arn:aws:iam::111122223333:user/ci-deploy"
ev = [
    {"eventTime": "2026-11-30T02:00:00Z", "eventName": "GetCallerIdentity", "arn": dev},
]
ev += [{"eventTime": f"2026-11-30T02:01:{i:02d}Z", "eventName": "ListUsers", "arn": dev, "errorCode": "AccessDenied"} for i in range(12)]
ev += [
    {"eventTime": "2026-11-30T02:03:00Z", "eventName": "CreateAccessKey", "arn": dev, "targetUser": "adm-tkeller"},
    {"eventTime": "2026-11-30T02:04:00Z", "eventName": "CreateAccessKey", "arn": "arn:aws:iam::111122223333:user/pat", "targetUser": "pat"},
    {"eventTime": "2026-11-30T02:05:00Z", "eventName": "StopLogging", "arn": "arn:aws:iam::111122223333:user/adm-tkeller"},
    {"eventTime": "2026-11-30T08:15:00Z", "eventName": "ConsoleLogin", "arn": "arn:aws:iam::111122223333:user/r.okafor", "mfa": "No"},
    {"eventTime": "2026-11-30T08:16:00Z", "eventName": "ConsoleLogin", "arn": "arn:aws:iam::111122223333:user/pat", "mfa": "Yes"},
]
assert alerts(ev, 10) == [("2026-11-30T02:01:09Z", "enumeration"), ("2026-11-30T02:03:00Z", "key-for-other-user"), ("2026-11-30T02:05:00Z", "defense-impairment"), ("2026-11-30T08:15:00Z", "console-no-mfa")], "Four alerts tell the story of the intrusion"
assert alerts(ev, 20)[0][1] == "key-for-other-user", "Below the threshold there's no enumeration alert"
--- hint
Walk the events once. Keep a per-caller count of AccessDenied errors and emit "enumeration" exactly when the count reaches the threshold. The user name is `arn.split("/")[-1]`.
:::

## Responding to a leaked access key

1. **Disable or delete the key** immediately (and check for others the attacker created).
2. **Review CloudTrail** for everything that key, and anything it created, did.
3. **Remove persistence**: new users, keys, roles, trust relationships, Lambda functions, scheduled tasks.
4. **Check for damage**: data access, snapshot sharing, compute launched in every region, billing anomalies.
5. **Fix the cause**: secret scanning in CI, roles instead of keys, and least privilege so the next leak matters less.

:::quiz
Q: An attacker with stolen credentials calls StopLogging on CloudTrail. Which ATT&CK tactic is this?
+ Defense Impairment
- Initial Access
- Exfiltration
- Discovery
E: Turning off defenders' visibility is defence impairment.

Q: Why do many cloud intrusions involve no malware at all?
+ Attackers with valid credentials can do everything through the provider's normal APIs
- Cloud providers block all malware
- Malware can't run in the cloud
- Logs aren't kept in the cloud
E: Living off the cloud means detection must focus on API behaviour.

Q: What's the first action when an access key is found in a public repository?
+ Disable or delete the key, then investigate what it was used for
- Delete the repository and move on
- Wait to see if it's used
- Rotate the root password only
E: Revoke first: automated scanners find leaked keys within minutes.
:::

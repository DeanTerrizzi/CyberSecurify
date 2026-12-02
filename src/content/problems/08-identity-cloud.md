---
topic: identity-cloud
---

:::problem
id: idc-phishing-resistant
title: Phishing-resistant MFA
difficulty: 1
tags: mfa, identity
--- prompt
Which MFA method resists real-time phishing proxies that relay codes to the real site?
--- choices
+ FIDO2 security keys or passkeys
- SMS one-time codes
- Authenticator app TOTP codes
- Push notifications without number matching
--- solution
**FIDO2/WebAuthn** binds the signature to the website's origin, so a look-alike domain gets nothing usable. Codes and simple pushes can be relayed or fatigued.
:::

:::problem
id: idc-mfa-fatigue
title: MFA fatigue
difficulty: 1
tags: mfa, social engineering
--- prompt
A user receives 20 push prompts at 1 a.m. and finally approves one. What attack is this, and what mitigates it?
--- choices
+ MFA fatigue (push bombing); number matching, rate limits and phishing-resistant methods help
- Credential stuffing; longer passwords fix it
- SQL injection; parameterised queries fix it
- A DDoS attack; a CDN fixes it
--- solution
The attacker already has the password and spams prompts until the user gives in. **Number matching**, prompt limits and FIDO2 stop it.
:::

:::problem
id: idc-iam-eval
title: IAM evaluation
difficulty: 2
tags: aws, iam
--- prompt
A role's identity policy allows `s3:*` on `arn:aws:s3:::reports/*`. A service control policy on the account denies `s3:DeleteObject`. Can the role delete `reports/q4.pdf`?
--- choices
+ No: the explicit deny in the SCP wins
- Yes: the identity policy allows s3:*
- Yes: SCPs only apply to root
- Only with MFA
--- solution
An **explicit Deny** anywhere in the evaluation chain overrides any Allow. SCPs cap what any principal in the account can do.
:::

:::problem
id: idc-passrole
title: iam:PassRole
difficulty: 3
tags: aws, privilege escalation
--- prompt
A developer has `iam:PassRole` on all roles plus `lambda:CreateFunction` and `lambda:InvokeFunction`. Why is this an escalation risk?
--- choices
+ They can create a function that runs with any (more powerful) role and act through it
- PassRole lets them read all passwords
- Lambda functions can't use roles
- It's only a risk without MFA
--- solution
**PassRole + compute creation** = acting as any role you can pass. Restrict PassRole to specific role ARNs.
:::

:::problem
id: idc-public-bucket
title: The public bucket
difficulty: 1
tags: cloud, storage
--- prompt
Which setting most directly prevents an S3 bucket from being made public by mistake?
--- choices
+ S3 Block Public Access (at account and bucket level)
- Enabling versioning
- Enabling server-side encryption
- Turning on transfer acceleration
--- solution
**Block Public Access** overrides public ACLs and policies. Encryption and versioning protect data but don't stop public exposure.
:::

:::problem
id: idc-oauth-pkce
title: PKCE
difficulty: 2
tags: oauth
--- prompt
What does PKCE protect against in the OAuth authorisation code flow?
--- choices
+ An intercepted authorisation code being redeemed by someone other than the client that started the flow
- Weak user passwords
- Cross-site scripting
- Expired access tokens
--- solution
The client proves it holds the **code verifier** matching the challenge it sent at the start, so a stolen code is useless.
:::

:::problem
id: idc-saml-golden
title: Golden SAML
difficulty: 3
tags: saml, identity
--- prompt
An attacker steals an identity provider's token-signing certificate and private key. What can they do?
--- choices
+ Forge SAML assertions for any user to any federated application, bypassing passwords and MFA
- Only read the IdP's logs
- Decrypt TLS traffic to the IdP
- Nothing without a user's password
--- solution
That's **Golden SAML**: applications trust anything signed with that key. Protect signing keys as tier-0 assets (HSMs, restricted access) and monitor for unusual token issuance.
:::

:::problem
id: idc-cloudtrail-stop
title: Suspicious API call
difficulty: 1
tags: aws, detection
--- prompt
Which CloudTrail event should page someone immediately if unexpected?
--- choices
+ StopLogging on the organisation trail
- DescribeInstances
- GetObject on a public website bucket
- ListBuckets by a monitoring tool
--- solution
Turning off logging is **Defense Impairment**. Protect trails with SCPs and alert on StopLogging, DeleteTrail and UpdateTrail.
:::

:::problem
id: idc-leaked-key
title: Leaked access key
difficulty: 2
tags: aws, incident response
--- prompt
An AWS access key was pushed to a public GitHub repository 10 minutes ago. What's the right order?
--- choices
+ Deactivate the key, review CloudTrail for its use and anything it created, remove persistence, then fix the cause
- Delete the repository, then wait
- Rotate the root password only
- Contact GitHub and wait for a reply
--- solution
Automated scanners find leaked keys within minutes. **Revoke first**, then investigate everything the key (and any new identities it created) did.
:::

:::problem
id: idc-k8s-secret
title: Kubernetes Secrets
difficulty: 2
tags: kubernetes
--- prompt
Someone says "Kubernetes Secrets are encrypted, so anyone can read the YAML". What's wrong?
--- choices
+ Secrets are only base64-encoded by default; encryption at rest must be configured and RBAC must restrict who can read them
- Nothing, Secrets are encrypted with AES by default
- Secrets are stored only in memory
- Secrets can't be read by anyone
--- solution
**base64 is encoding**, not encryption. Enable encryption at rest, restrict `get`/`list` on secrets, and consider an external secrets manager.
:::

:::problem
id: idc-zt-decision
title: Zero trust access
difficulty: 2
tags: zero trust
--- prompt
Under zero trust, an employee on the office Wi-Fi requests the payroll app from an unmanaged personal laptop. What should happen?
--- choices
+ Deny or limit access: being on the internal network doesn't grant trust, and the device fails the posture requirement
- Allow it, because they're inside the office
- Allow it if they're in the finance team
- Allow it if the request uses HTTPS
--- solution
Access depends on **identity, device health and context**, never network location alone.
:::

:::problem
id: idc-review-policy-open
title: Review an IAM policy
difficulty: 3
tags: aws, iam, interview
--- prompt
Review this policy attached to a CI role and suggest improvements:

```json
{"Effect": "Allow", "Action": ["s3:*", "iam:*", "ec2:*"], "Resource": "*"}
```
--- solution
- **iam:\*** lets the CI role create users, keys and policies: full account takeover if CI is compromised. Remove it or limit to specific, necessary actions on specific roles.
- **s3:\*** on every bucket: restrict to the artefact bucket and the needed actions (`s3:PutObject`, `s3:GetObject`).
- **ec2:\***: limit to the actions deploys need, with conditions on tags or regions.
- Use **OIDC federation** with short-lived credentials rather than stored keys; restrict the trust policy to the specific repository and branch.
- Add a permission boundary or SCP guardrails and monitor the role's activity.
:::

---
id: identity-cloud
title: Identity & Cloud
description: Authentication, federation, tokens and the cloud controls that stop most breaches.
icon: Cloud
---

Q: Phishing-resistant MFA
A: **FIDO2/WebAuthn** security keys and passkeys: the signature is bound to the real site's origin, so look-alike sites get nothing.

Q: MFA fatigue
A: Spamming push prompts until the user approves. Stop it with number matching, rate limits and FIDO2.

Q: OAuth vs OpenID Connect
A: OAuth 2.0 delegates **authorisation** (access tokens); OIDC adds **authentication** on top (ID tokens).

Q: PKCE
A: Proof Key for Code Exchange: binds an authorisation code to the client's secret verifier, so stolen codes are useless.

Q: Key JWT claims to validate
A: `iss` (issuer), `aud` (audience), `exp` (expiry), plus a pinned algorithm and key.

Q: SAML assertion
A: A signed XML statement from an identity provider about a user, consumed by a service provider.

Q: Golden SAML
A: Forging SAML assertions with a stolen token-signing key to impersonate anyone.

Q: Shared responsibility model
A: The provider secures the cloud itself; you always secure identities, access, configuration and data.

Q: AWS policy evaluation
A: Default deny; an explicit Deny always wins; otherwise an applicable Allow permits, within guardrails (SCPs, permission boundaries).

Q: Service control policy (SCP)
A: An AWS Organizations guardrail capping what any identity in an account can do.

Q: iam:PassRole risk
A: Combined with launching compute, it lets a user run code as a more powerful role.

Q: IMDSv2
A: Session-token-based EC2 metadata access that blocks simple SSRF theft of instance credentials.

Q: CSPM
A: Cloud security posture management: continuous checks of cloud configuration against best practices.

Q: Kubernetes Pod Security Standards
A: Three profiles: **Privileged**, **Baseline** (blocks known escalations) and **Restricted** (hardened best practice).

Q: Kubernetes Secrets by default
A: Only base64-encoded. Enable encryption at rest and restrict access with RBAC.

Q: Zero trust in one line
A: No implicit trust from network location: every request is evaluated on identity, device and context.

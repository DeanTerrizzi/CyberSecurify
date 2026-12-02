---
id: oauth-oidc-saml
title: OAuth, OpenID Connect and SAML
summary: Single sign-on and delegated access explained: who issues what to whom, the authorization code flow with PKCE, and common mistakes.
minutes: 18
xp: 80
tags: oauth, oidc, saml, sso, identity
---

"Sign in with Google", corporate single sign-on, and apps that post to your calendar all rest on three standards that are easy to mix up.

## Three standards, three jobs

| Standard | Answers | Typical use |
|---|---|---|
| **OAuth 2.0** | "May this app do X on my behalf?" (delegated **authorization**) | An app reading your calendar without your password |
| **OpenID Connect (OIDC)** | "Who is this user?" (**authentication**, built on OAuth) | "Sign in with…" buttons |
| **SAML 2.0** | "Who is this user?" via signed XML assertions | Older enterprise single sign-on |

The cast is the same in each: the **user**, the app (the **client** or **service provider**), and the **identity provider** (IdP) that knows the user, such as Entra ID, Okta or Google.

## The authorization code flow with PKCE

The recommended flow for web, mobile and desktop apps:

:::widget oauth-flow
:::

Key ideas:

- Your **password only ever goes to the identity provider**, never to the app.
- The app gets a short-lived **authorization code** through the browser, then swaps it for tokens over a direct server-to-server connection.
- **PKCE** (proof key for code exchange) ties the code to the app instance that started the flow: the app sends a hash of a random secret up front and the secret itself at the exchange, so an intercepted code is useless.
- **`state`** ties the response to the user's browser session, preventing login CSRF.
- The **ID token** (OIDC) says who you are; the **access token** says what the app may do. Scopes limit that, and access tokens should be short-lived.

## What goes wrong

- **Loose redirect URI matching**: if the IdP accepts any redirect starting with the registered prefix, an attacker can steer codes to their own site. Redirect URIs must match exactly.
- **Over-broad scopes and consent phishing**: attackers register a malicious app and trick users into granting it mailbox access. No password is stolen, and MFA doesn't help, because the user approved it. Admins should restrict which apps users may consent to.
- **Token theft**: refresh tokens and session cookies stolen by infostealers give long-lived access.
- **SAML signature mistakes**: libraries that validate one part of an XML document but read data from another have enabled "signature wrapping" attacks.

:::callout key Delegation is not authentication
Plain OAuth access tokens prove an app was granted access, not who the user is. Using them as a login (instead of OIDC's ID token) has caused real account-takeover bugs.
:::

:::quiz
Q: Which standard is designed for delegated authorization, letting an app act on your behalf?
+ OAuth 2.0
- OpenID Connect
- SAML 2.0
- Kerberos
E: OAuth grants scoped access; OIDC adds identity on top.

Q: What does PKCE protect against?
+ A stolen authorization code being exchanged for tokens by someone else
- Phishing of the user's password
- Expired certificates
- SQL injection
E: Without the original code verifier, an intercepted code can't be redeemed.

Q: A user grants a malicious third-party app "read your mail" access. Why doesn't MFA stop it?
+ The user legitimately approved the access; no credentials were stolen
- MFA doesn't work with email
- OAuth disables MFA
- The app cracked the MFA code
E: Consent phishing abuses a legitimate approval. Limiting which apps users can consent to is the control.
:::

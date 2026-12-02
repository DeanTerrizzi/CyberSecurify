---
id: social-engineering
title: Social Engineering and Phishing
summary: How attackers manipulate people, from classic phishing to MFA fatigue, proxy phishing kits and deepfakes, and what actually helps.
minutes: 16
xp: 70
tags: phishing, social engineering, bec, mfa
---

The easiest way into most organisations isn't a clever exploit. It's persuading a person to click, type, approve or pay. **Social engineering** exploits human instincts (helpfulness, urgency, fear, respect for authority) rather than software bugs.

## The main forms

- **Phishing**: mass emails leading to fake login pages or malicious attachments.
- **Spear phishing**: tailored to one person or team, using details from LinkedIn or earlier breaches. **Whaling** targets executives.
- **Smishing and vishing**: phishing by text message and by voice call. **Quishing** hides the link in a QR code, which also slips it past email link scanners.
- **Business email compromise (BEC)**: impersonating or hijacking an executive's or supplier's mailbox to redirect payments. Unglamorous, and among the most costly crimes reported to the FBI each year.
- **Pretexting**: inventing a scenario ("I'm from IT, I need to verify your account").
- **MFA fatigue**: spamming push-approval requests until someone taps "approve" to make them stop.
- **Deepfakes**: in a widely reported 2024 case, an employee of the engineering firm Arup in Hong Kong transferred about US\$25 million after a video call in which the "CFO" and colleagues were all deepfakes.

## Proxy phishing beats weak MFA

Modern phishing kits act as an **adversary in the middle (AitM)**: the fake page relays everything to the real site in real time, so the victim completes MFA, and the attacker captures the resulting **session cookie**. Push notifications and one-time codes are vulnerable to this; **phishing-resistant MFA** (FIDO2 security keys and passkeys) isn't, because the cryptography is bound to the real website's domain.

## Reading an email like an analyst

Headers tell you more than the display name ever will. Look at the authentication results (**SPF**, **DKIM** and **DMARC**), the real sending domain, any Reply-To that differs from From, and where links actually point.

:::widget phishing-analyzer
:::

## What actually helps

1. **Technical controls first**: email filtering, DMARC enforcement for your own domains, link rewriting, phishing-resistant MFA.
2. **Processes that don't rely on spotting the trick**: verify payment changes by calling a known number; require two people for large transfers.
3. **Make reporting easy and blameless.** A "report phish" button and a quick thank-you get you early warning. Shaming people who click makes them hide mistakes.

:::callout tip Training is a layer, not a wall
Good training helps, but some well-crafted lures will always get through. Plan for the click: limit what one compromised account can do, and detect what happens next.
:::

:::quiz
Q: Why does a proxy (adversary-in-the-middle) phishing kit defeat push and one-time-code MFA?
+ The victim completes MFA on the real site through the proxy, and the attacker steals the session cookie
- It cracks the MFA codes
- It disables MFA on the account
- It reads the victim's phone
E: The login is real; the attacker just captures the session it produces. Passkeys and FIDO2 keys resist this because they check the real domain.

Q: A supplier emails asking you to update their bank details. The email passes SPF, DKIM and DMARC. What should you do?
+ Verify by phone using a number you already had on file
- Update it: authentication passed, so it's genuine
- Reply to the email to confirm
- Forward it to the whole finance team
E: Passing checks proves the email came from the supplier's systems, which a compromised mailbox also does. Verify out of band.

Q: Why is a blameless reporting culture important?
+ People report quickly, giving defenders early warning, instead of hiding mistakes
- It removes the need for technical controls
- It stops phishing emails arriving
- It satisfies auditors
E: The first report often decides how big an incident becomes.
:::

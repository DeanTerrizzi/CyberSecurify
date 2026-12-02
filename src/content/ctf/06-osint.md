---
category: osint
---

:::problem
id: ctf-osint-txt
title: Public by design
difficulty: 1
tags: dns, osint
flag: CY{txt_r3c0rds_4r3_publ1c}
--- prompt
Start your reconnaissance of Larkspur Labs (a fictional company) with public DNS:

```
$ dig +short TXT larkspur.example
"v=spf1 include:_spf.mailhost.example include:sendgrid.example ~all"
"google-site-verification=Xb7kQ2v9mPz0aW4tY8rN1cL6dF3hJ5sE"
"larkspur-ci-bootstrap=CY{txt_r3c0rds_4r3_publ1c}"
"MS=ms84519237"
```

What does DNS reveal that it shouldn't?
--- hint
TXT records are readable by anyone on the internet.
--- solution
Besides revealing the company's email and SaaS providers (SPF includes, verification tokens), someone put a CI bootstrap value in a TXT record. DNS is public by design: never store secrets there.
:::

:::problem
id: ctf-osint-ct
title: Certificate breadcrumbs
difficulty: 2
tags: certificate transparency, recon
flag: CY{jenkins-staging.larkspur.example}
--- prompt
Certificate transparency search results for `%.larkspur.example`:

| Logged | Name | Issuer |
|---|---|---|
| 2026-01-10 | larkspur.example | R10 |
| 2025-02-11 | www.larkspur.example | R11 |
| 2024-03-12 | mail.larkspur.example | R12 |
| 2026-04-13 | vpn.larkspur.example | R13 |
| 2025-05-14 | status.larkspur.example | R10 |
| 2024-06-15 | jenkins-staging.larkspur.example | R11 |
| 2026-07-16 | shop.larkspur.example | R12 |
| 2025-08-17 | autodiscover.larkspur.example | R13 |

One hostname points at a build server that was never meant to be public. The flag is that hostname: `CY{hostname}`.
--- hint
Which of these names suggests a continuous integration (CI) server?
--- solution
Jenkins is a widely used CI server, and `-staging` hosts are often less protected than production. Every publicly trusted certificate is logged, so CT logs reveal hostnames companies never advertised: check your own regularly.
:::

:::problem
id: ctf-osint-exif
title: Where was this taken?
difficulty: 2
tags: exif, geolocation
flag: CY{paris}
--- prompt
An employee posted a team photo from an "undisclosed offsite location". The image still has its metadata:

```
ExifTool Version Number         : 12.92
File Name                       : team-offsite.jpg
Make                            : Apple
Camera Model Name               : iPhone 15 Pro
Create Date                     : 2026:09:18 19:42:11
Artist                          : r.okafor
GPS Latitude                    : 48 deg 51' 30.24" N
GPS Longitude                   : 2 deg 17' 40.20" E
GPS Altitude                    : 57.3 m Above Sea Level
```

The flag is the city where the photo was taken, in lower case: `CY{city}`.
--- hint
Convert degrees, minutes and seconds to decimal: 48 + 51/60 + 30.24/3600.
--- hint
48.8584° N, 2.2945° E is one of the most famous landmarks in Europe.
--- solution
The coordinates are 48.8584° N, 2.2945° E: the Eiffel Tower, in **Paris**. Phones embed GPS positions in photos by default; strip metadata before publishing, especially for people whose location should stay private.
:::

:::problem
id: ctf-osint-git
title: Deleted, not gone
difficulty: 1
tags: git, secrets
flag: CY{g1t_n3v3r_f0rg3ts}
--- prompt
Larkspur's public repository has a reassuring latest commit:

```diff
commit 3f9c2e1a7b (HEAD -> main)
Author: build-bot <ci@larkspur.example>
Date:   Mon Nov 30 18:02:44 2026 +0000

    remove secrets from config (oops)

diff --git a/deploy/settings.env b/deploy/settings.env
--- a/deploy/settings.env
+++ b/deploy/settings.env
@@ -3,6 +3,6 @@ APP_ENV=production
 REGION=eu-west-1
 LOG_LEVEL=info
-DEPLOY_TOKEN=CY{g1t_n3v3r_f0rg3ts}
+DEPLOY_TOKEN=${DEPLOY_TOKEN}
 FEATURE_FLAGS=new-checkout
```

What secret is still exposed?
--- hint
In a diff, lines starting with `-` show what was removed. The old version is still in the history.
--- solution
Removing a secret in a new commit doesn't remove it from the repository's history: anyone can read the previous version. The only safe response is to **revoke and rotate** the secret, then (optionally) rewrite history. Secret scanning in CI stops this before it's pushed.
:::

:::problem
id: ctf-osint-email
title: Guess the address
difficulty: 2
tags: osint, email, social engineering
flag: CY{t.keller@larkspur.example}
--- prompt
From Larkspur's "Our team" page:

| Name | Role |
|---|---|
| Priya Raman | Chief Executive Officer |
| Tamsin Keller | Chief Financial Officer |
| Rafe Okafor | Head of Finance Operations |
| Jonah Lee | IT Director |

A press release lists a contact: *For media enquiries contact Rafe Okafor, r.okafor@larkspur.example*.

What is the CFO's most likely email address? The flag is `CY{address}`.
--- hint
Work out the pattern from the known address: which part of the name, and what separator?
--- solution
The known address uses the first initial, a dot and the surname. Applied to Tamsin Keller: `t.keller@larkspur.example`. Attackers do exactly this to target executives in business email compromise, which is why email authentication (DMARC) and payment verification procedures matter.
:::

:::problem
id: ctf-osint-wayback
title: The internet remembers
difficulty: 3
tags: osint, web archives
flag: CY{th3_1nt3rn3t_r3m3mb3rs}
--- prompt
Larkspur's current site is clean, but a web archive kept older copies:

```
== web.archive.example snapshot: larkspur.example/robots.txt (2024-03-02) ==
User-agent: *
Disallow: /cart/
Disallow: /old-admin-7f3a/
Disallow: /search

== web.archive.example snapshot: larkspur.example/old-admin-7f3a/ (2024-04-11) ==
<html><head><title>Admin</title></head>
<body>
<h1>Maintenance console</h1>
<!-- TODO remove before launch: bWFpbnRlbmFuY2UgcGFzc3BocmFzZTogQ1l7dGgzXzFudDNybjN0X3IzbTNtYjNyc30= -->
<form method="post"><input name="u"><input name="p" type="password"></form>
</body></html>
```
--- hint
`robots.txt` tells crawlers what not to index, which also tells everyone where the interesting pages are.
--- hint
The HTML comment is Base64.
--- solution
The archived `robots.txt` points to a hidden admin path; the archived copy of that page contains a developer comment whose Base64 decodes to a passphrase with the flag. Robots.txt is not access control, and archives keep pages long after they're taken down.
:::

# Roadmap

CyberSecurify grows with every release, on the road to 1.0: a complete, job-ready path for every security role, kept in step with how the job market is changing. This is the current plan; suggestions and contributions are welcome via GitHub issues.

## Shipped in 0.1.0: Initial Access 🚪

All five tracks (Guest Access, User Space, Sudo, Ring 0 and Root Access) with 124 lessons, 45 interactive labs, a simulated Linux shell with six scenarios, 106 coding exercises in Python and C, a CTF Arena with 41 challenges, 183 practice problems, 196 flashcards, five interview drills and mock interviews for eight roles, and the Job Market Radar, on macOS, Windows, Android, iPhone and iPad.

## Every release: the Job Market Radar

Security hiring is changing quickly, especially around AI. Every release refreshes `src/content/market.ts` with the newest sourced data (job-posting analyses, workforce studies, new certifications and standards) and updates the role outlooks and advice to match. A test fails the build if the snapshot wasn't prepared for the version being released, so it can't quietly go stale. When the data shifts, the career lessons and mock-interview mixes shift with it.

## The road to 1.0

Release names follow the attack lifecycle.

| Version | What it adds |
|---|---|
| **0.2.0 Persistence** | Proof of skill: portfolio projects that export as GitHub repositories (a tested detection pipeline, a documented home-lab build, an incident report), a readiness score for each role, an exam for each track, and Security+ SY0-801 practice exams. |
| **0.3.0 Privilege Escalation** | Interview conditions: timed practical assessments, full interview loops for each role, take-home simulations and practice for AI-assisted interview rounds. |
| **0.4.0 Lateral Movement** | Research training: reproducing published vulnerabilities in sandboxed labs, variant hunting, writing advisories, and an open-ended research project that ends in a written report. |
| **0.5.0 Collection** | Graduate depth: kernel and browser exploitation concepts, mobile and OT/ICS security, side channels, protocol analysis and privacy engineering. |
| **1.0 Impact** | Job-ready: every area above in place for every role. |

## Along the way

**More labs**: an optional real Linux virtual machine alongside the built-in shell, a Sigma and YARA rule tester against realistic event and sample sets, packet capture analysis, Windows event-log investigations, Kerberos delegation abuse, a cloud attack-path graph, OAuth device-code phishing, and a phishing-kit teardown.

**App features**:

- Downloadable content packs so new lessons and challenges arrive without reinstalling
- Optional progress sync between devices (desktop and phone)
- Google Play, TestFlight and App Store listings
- Signed and notarised macOS builds; a signed Windows installer
- An offline bundle of the Python runtime
- Notes and highlights inside lessons
- Linux builds (AppImage) and localisation

## How releases work

Each release bumps the version, adds a "What's new" entry (shown in-app), refreshes the Job Market Radar, and publishes the desktop and mobile apps through GitHub Actions, with SHA-256 checksums and a Microsoft Defender scan of the Windows build. New lessons, labs and problems are tagged with the version they were `added` in and get a **NEW** badge.

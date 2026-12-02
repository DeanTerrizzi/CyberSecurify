<p align="center">
  <img src="build/icon.png" width="120" alt="CyberSecurify icon" />
</p>

<h1 align="center">CyberSecurify</h1>

<p align="center">
  <b>Learn cybersecurity by doing it: from how networks work to exploitation, detection engineering and AI security.</b><br/>
  Interactive lessons · hands-on labs · real Python and C · a CTF Arena · interview prep · desktop, Android and iPhone/iPad.
</p>

<p align="center">
  <a href="https://github.com/DeanTerrizzi/CyberSecurify/releases/latest"><img alt="Latest release" src="https://img.shields.io/github/v/release/DeanTerrizzi/CyberSecurify?label=download&color=10b981"></a>
  <a href="https://github.com/DeanTerrizzi/CyberSecurify/actions/workflows/ci.yml"><img alt="CI" src="https://github.com/DeanTerrizzi/CyberSecurify/actions/workflows/ci.yml/badge.svg"></a>
  <img alt="Platforms" src="https://img.shields.io/badge/platforms-macOS%20%7C%20Windows%20%7C%20Android%20%7C%20iOS-f59e0b">
  <a href="LICENSE"><img alt="MIT License" src="https://img.shields.io/badge/license-MIT-34d399"></a>
</p>

<p align="center">
  <img src="docs/screenshots/home.png" alt="CyberSecurify home screen" width="900" />
</p>

---

CyberSecurify is a free, open-source app for becoming a **cybersecurity professional**: SOC analyst, security engineer, AppSec or AI security engineer, penetration tester, GRC specialist or researcher. It starts at "what do security people actually do?" and goes all the way to heap exploitation, Kerberos attacks, detection engineering and securing AI agents, with the interview preparation to get hired at the end. Every concept comes with something to **do**: a quiz, a lab to break things in safely, a flag to capture, or Python and C to write and test.

It's built to make you job-ready, and to be honest about the job market you're entering. It can't promise you a job, but it covers what employers test, makes you practise it, and tracks how the field is changing.

## What's inside

| | |
|---|---|
| 📚 **124 interactive lessons** | Five tracks: **Guest Access** (foundations), **User Space** (the core disciplines: identity, network defence, web, SOC, incident response, vulnerability management, pentesting, GRC), **Sudo** (engineering: AppSec, detection, cloud, automation, architecture, applied crypto, AI security), **Ring 0** (advanced: memory corruption, reversing, malware, cryptanalysis, Active Directory, hunting, vulnerability research) and **Root Access** (careers). About 37 hours of material with 379 quiz questions. |
| 🧪 **45 interactive labs** | Inject SQL into a real (in-app) database, trigger XSS and CSRF, forge JWTs, bypass an SSRF blocklist, smash a stack and watch canaries and ASLR stop you, step through x86 assembly, crack passwords and RSA, run a padding oracle, write firewall and IDS rules, hunt through logs with SQL, map an Active Directory attack path, evaluate cloud IAM policies and attack an AI agent with prompt injection. |
| 🐧 **A Linux shell** | A simulated Linux machine inside the app, with six scenario boxes: first steps, permissions, log hunting, privilege escalation, a writable root cron job and a full incident investigation. |
| 🐍 **106 coding exercises** | 102 in **Python** (running locally via [Pyodide](https://pyodide.org), with the `cryptography` library and SQLite) and 4 in **C**, compiled on [Compiler Explorer](https://godbolt.org) with AddressSanitizer and UndefinedBehaviorSanitizer. Write a detection, fix an injection, build a fuzzer, parse a PE header, implement Håstad's attack: hidden tests check your work. |
| 🚩 **CTF Arena** | 41 capture-the-flag challenges across crypto, web, forensics, reversing, Linux and OSINT, several played inside the real labs, plus a daily flag. |
| 🎯 **183 practice problems** | Networking, systems, crypto, web, network attacks, detection, incident response, identity and cloud, exploitation, malware, GRC, AI security, threat modelling, security napkin maths and coding, with hints and full solutions. |
| 🎤 **Interview prep** | The **Port & Event ID Sprint**, **Keyspace & Napkin Math**, **Spot the Vulnerability**, an **Alert Triage Desk** where an AI assistant drafts verdicts that are wrong about half the time, **Tabletop** incident exercises, and timed **Mock Interviews** for SOC, security engineering, AppSec, AI security, pentesting, GRC, research and security design. |
| 📈 **Job Market Radar** | How security work is shifting (fewer postings, a skills squeeze, the rise of AI security), with every figure sourced, refreshed with each release. |
| 🧠 **Spaced repetition** | 196 flashcards in 12 decks: ports, Windows event IDs, the 15 ATT&CK tactics, the OWASP Top 10s, GRC deadlines and more, on a Leitner schedule. |
| 🌟 **Motivation that works** | XP, levels, streaks, daily goals, 37 achievements and Shellby, a turtle whose shell is a shield. Light and dark themes. |

### The curriculum

| Track | Modules |
|---|---|
| **Guest Access** · Beginner | Welcome to Cybersecurity · How Computers Work · Networking Essentials · Linux & the Command Line · Windows & Active Directory Basics · Python for Security · Cryptography Basics · Threats & Security Principles |
| **User Space** · Intermediate | Identity & Access · Network Security & Defense · Web Application Security · Security Operations · Incident Response & Forensics · Vulnerability Management · Ethical Hacking & Penetration Testing · Governance, Risk & Compliance |
| **Sudo** · Engineering | Secure Coding & AppSec · Detection Engineering · Cloud & Container Security · Automation & DevSecOps · Security Architecture & Zero Trust · Applied Cryptography · AI Security |
| **Ring 0** · Advanced | Memory Corruption & Exploitation · Reverse Engineering · Malware Analysis · Cryptanalysis & Post-Quantum · Advanced Web & API Attacks · Active Directory Attack & Defense · Threat Hunting & Intelligence · Vulnerability Research |
| **Root Access** · Career | Breaking Into Cybersecurity · Interview Mastery · Build Your Edge |

The content tracks current standards: the OWASP Top 10:2025, MITRE ATT&CK v19+ (including the Stealth and Defense Impairment tactics), NIST CSF 2.0, the 2024 post-quantum standards and the new Security+ SY0-801 exam objectives.

## Screenshots

| | |
|---|---|
| ![A lesson with an embedded SQL injection lab](docs/screenshots/lesson.png) | ![The stack smashing lab](docs/screenshots/lab.png) |
| **Lessons** with live, embedded labs | **Labs** like the stack smasher |
| ![The Linux shell](docs/screenshots/shell.png) | ![A CTF challenge](docs/screenshots/ctf-challenge.png) |
| **A Linux shell** with self-checking objectives | **CTF Arena** challenges, some played in the labs |
| ![The Alert Triage Desk](docs/screenshots/triage.png) | ![The Job Market Radar](docs/screenshots/jobs.png) |
| **Alert Triage Desk**: check the AI's verdicts | **Job Market Radar**: where the work is going |

## Download

Grab the latest version from the **[Releases page](https://github.com/DeanTerrizzi/CyberSecurify/releases/latest)**:

| Platform | File |
|---|---|
| macOS: Apple Silicon (M1 and later) | `CyberSecurify-<version>-mac-arm64.dmg` |
| macOS: Intel | `CyberSecurify-<version>-mac-x64.dmg` |
| Windows 10/11 (64-bit) | `CyberSecurify-Setup-<version>.exe` |
| Android phones and tablets (Android 7+) | `CyberSecurify-<version>-android.apk` |
| iPhone and iPad (iOS 15+) | `CyberSecurify-<version>-ios-unsigned.ipa` (see below) |

Requires macOS 12 (Monterey) or later, Windows 10 or later, Android 7 or later, or iOS 15 or later.

**First launch.** The builds aren't signed with paid Apple or Microsoft certificates yet, so your OS will ask you to confirm:

- **macOS:** drag CyberSecurify into Applications, then **right-click → Open** the first time. On macOS 15+, open it once, then go to *System Settings → Privacy & Security* and click **Open Anyway**. If macOS reports the app as "damaged", run `xattr -cr /Applications/CyberSecurify.app` in Terminal.
- **Windows:** if SmartScreen appears, click **More info → Run anyway**.
- **Android:** open the release page on your phone and download the `.apk`. Android asks you to allow installs from your browser the first time (*Settings → Apps → Special app access → Install unknown apps*). Then open the file and tap **Install**. If Google Play Protect says it doesn't recognise the developer, tap **More details → Install anyway**.
- **iPhone and iPad:** Apple only lets App Store and TestFlight apps install directly, so the `.ipa` is unsigned. You can sideload it with a tool such as [AltStore](https://altstore.io) or [Sideloadly](https://sideloadly.io) and a free Apple ID (sideloaded apps must be re-signed every 7 days).

Each release's files come with SHA-256 checksums so you can verify your download.

**Updates.** Windows installs update automatically in the background. On macOS, Android and iOS, CyberSecurify shows a banner with a download link whenever a new version is released.

**Your data.** Progress is stored locally on your device, with no account and no tracking. Export and import backups from Settings. Everything runs on your device, with two exceptions you control:

- **Python** runs locally in a sandbox, but its runtime is downloaded from the jsDelivr CDN the first time you run code, then cached.
- **C exercises** are compiled and run on [Compiler Explorer](https://godbolt.org), a free public service. Your code is only sent there after you turn it on in Settings or the first C exercise asks you, so don't paste anything private into C exercises.

## Safety and ethics

Every attack in CyberSecurify happens inside the app's own simulations, against fictional organisations (`*.example` domains and documentation IP ranges). The skills are real, and so are the laws: **only test systems you own or have written permission to test.** The lessons on authorisation, scope and disclosure are part of the curriculum for a reason.

## Build from source

Requirements: [Node.js](https://nodejs.org) 22+.

```bash
git clone https://github.com/DeanTerrizzi/CyberSecurify.git
cd CyberSecurify
npm install
npm run dev          # Vite dev server + Electron with hot reload
```

| Command | What it does |
|---|---|
| `npm run dev` | Run the app in development mode |
| `npm test` | Unit tests for the security library, shell, labs and drills, plus validation of every lesson, problem, flashcard and CTF challenge (including compiling every LaTeX expression and cross-checking links, icons and lab settings) |
| `npm run check:exercises` | Run every coding exercise's reference solution against its hidden tests (Python in Pyodide, C on Compiler Explorer), and check each starter fails |
| `npm run typecheck` | TypeScript checks for the renderer and the Electron main process |
| `npm run dist:mac` / `npm run dist:win` | Build installers into `release/` |
| `npm run screenshots` | Capture screenshots of the main screens with a demo profile |
| `npm run cap:sync` | Build the web app and sync it into the Android and iOS projects |

### Tech stack

Electron 43 · React 19 · TypeScript · Vite · Tailwind CSS 4 · Zustand · KaTeX · CodeMirror · Pyodide · sql.js · Capacitor (Android and iOS) · electron-builder. The labs run on a small TypeScript security library written for the app (`src/lib/sec/`: ciphers, AES, hashing, RSA, PKI, web attack models, firewall and IDS engines, IAM evaluation and more), and the Linux shell is a simulator with its own virtual file system (`src/lib/shell/`).

> Electron is pinned to the 43.x line because Electron 44+ requires macOS 13; staying on 43 keeps macOS 12 supported.

### Project layout

```
electron/            main process: secure app:// protocol, storage, menus, updates
src/
  content/           ← the curriculum (plain Markdown!)
    lessons/<track>/<module>/NN-slug.md
    problems/NN-topic.md
    flashcards/NN-deck.md
    ctf/NN-category.md
    curriculum.ts    tracks, modules, problem topics, CTF categories
    market.ts        Job Market Radar data, with sources
    releases.ts      in-app "What's new" highlights
  widgets/           the interactive labs
  pages/             app screens
  components/        UI kit, charts, quiz engine, code exercises
  lib/
    sec/             the security library behind the labs
    shell/           the Linux shell simulator and its scenarios
    drills/          interview drill generators
  store/             progress, XP, streaks, achievements, flashcard scheduling
android/, ios/       native projects (Capacitor)
tests/               unit tests and content validation
```

## Contributing content

Lessons, problems, flashcards and CTF challenges are **plain Markdown files** with a few small extensions (quizzes, embedded labs, coding exercises, flags). Adding a lesson is as simple as dropping a file into `src/content/lessons/...`. See **[CONTRIBUTING.md](CONTRIBUTING.md)** for the formats and the review checklist, and **[ROADMAP.md](ROADMAP.md)** for what's planned.

## Releasing an update

1. Add content or features, update `src/content/changelog.md`, the highlights in `src/content/releases.ts` and the Job Market Radar in `src/content/market.ts`, and bump `version` in `package.json`.
2. Commit, then tag and push: `git tag v0.2.0 && git push origin main --tags`.
3. GitHub Actions builds the macOS, Windows, Android and iOS apps and publishes a GitHub Release. Installed apps detect the new version automatically.

## Disclaimer

CyberSecurify is an educational project. Job-market figures come from the cited sources and describe trends, not guarantees. Certification details, regulations and hiring processes change over time; confirm them with primary sources. Company names, people and domains in the lessons and challenges are fictional unless a lesson cites a real public incident.

## License

[MIT](LICENSE)

## What's new in 0.1.0: Initial Access 🚪

The first release of CyberSecurify, a free app for becoming a cybersecurity professional, from foundations to exploitation, detection engineering and AI security.

- **124 interactive lessons** in five tracks: **Guest Access** (foundations), **User Space** (identity, network defence, web, SOC, incident response, vulnerability management, pentesting, GRC), **Sudo** (AppSec, detection, cloud, automation, architecture, applied crypto, AI security), **Ring 0** (memory corruption, reversing, malware, cryptanalysis, Active Directory, hunting, vulnerability research) and **Root Access** (careers and interviews).
- **45 hands-on labs**, including SQL injection against a real in-app database, JWT forgery, SSRF, a stack smasher, a padding oracle, cloud IAM evaluation and prompt injection against an AI agent, plus a **simulated Linux shell** with six scenarios.
- **106 coding exercises** with hidden tests: 102 in Python (run locally) and 4 in C (compiled on Compiler Explorer with sanitizers, opt-in).
- A **CTF Arena** with 41 challenges and a daily flag, **183 practice problems**, **196 flashcards**, interview drills including an **AI-assisted Alert Triage Desk**, and timed mock interviews for every security role.
- A **Job Market Radar** tracking how security hiring is shifting, with every figure sourced.

## Download

| Platform | File |
|---|---|
| **macOS (Apple Silicon, M1 and later)** | `CyberSecurify-<version>-mac-arm64.dmg` |
| **macOS (Intel)** | `CyberSecurify-<version>-mac-x64.dmg` |
| **Windows 10/11 (64-bit)** | `CyberSecurify-Setup-<version>.exe` |
| **Android phones and tablets** | `CyberSecurify-<version>-android.apk` |
| **iPhone and iPad** | `CyberSecurify-<version>-ios-unsigned.ipa` (sideload, see below) |

`SHA256SUMS.txt` lists a SHA-256 checksum for every file, so you can verify your download (`shasum -a 256 <file>` on macOS, `Get-FileHash <file>` in PowerShell).

### First launch

The builds are not yet signed with paid Apple or Microsoft certificates, so your OS will ask you to confirm:

- **macOS:** open the `.dmg`, drag CyberSecurify to Applications, then **right-click → Open** the first time (on macOS 15+, use *System Settings → Privacy & Security → Open Anyway*). If macOS says the app is "damaged", run `xattr -cr /Applications/CyberSecurify.app` in Terminal.
- **Windows:** if SmartScreen appears, click **More info → Run anyway**.
- **Android:** open this page on your phone and tap the `.apk`. The first time, Android asks you to allow installs from your browser; allow it, then tap **Install**. If Google Play Protect says it doesn't recognise the developer, tap **More details → Install anyway**. Future updates install straight over it and keep your progress.
- **iPhone and iPad:** Apple only installs App Store and TestFlight apps directly, so this build is unsigned. Install it with a sideloading tool such as [AltStore](https://altstore.io) or [Sideloadly](https://sideloadly.io) using your Apple ID (re-sign it every 7 days).

Windows installs update themselves automatically; on macOS, Android, iPhone and iPad the app shows a banner with a download link when a new version is out.

Everything you attack in CyberSecurify is simulated and fictional. Only test real systems you own or have written permission to test.

See the [changelog](https://github.com/DeanTerrizzi/CyberSecurify/blob/main/src/content/changelog.md) for the full list.

---
id: evidence-and-timelines
title: Evidence and Timelines
summary: Order of volatility, chain of custody and hashing, then building a single trustworthy timeline from logs in different time zones and formats.
minutes: 18
xp: 100
tags: forensics, incident response, timelines, chain of custody, utc
---

Investigations answer five questions: **what happened, when, how, how far did it spread, and is it over?** Every answer rests on evidence, and on putting events in the right order.

## Collecting evidence

**Order of volatility** (from RFC 3227): collect the most short-lived evidence first.

1. CPU registers and cache (rarely practical)
2. **Memory**: processes, network connections, decrypted data, injected code
3. Network state, running processes and logged-in users
4. Temporary files
5. **Disk**
6. Remote logs and monitoring data
7. Backups and archives

Handle evidence so it would stand up to scrutiny, even if you never expect a court case:

- **Hash** every image and file you collect (SHA-256) and record the hashes, proving nothing changed later.
- Keep a **chain of custody**: who collected what, when, how, and every hand it passed through.
- Work on **copies**, never the original, and use write blockers for physical disks.

## Building the timeline

The timeline is the backbone of every incident report. The classic trap: logs come from systems that record time differently.

- The email gateway logs in **UTC**.
- The laptop's EDR records **local time** with an offset.
- The proxy stores **Unix epoch seconds**.
- Some old system logs local time with **no time zone at all**.

Sort them as raw text and you get nonsense: lateral movement "before" the phishing email. **Normalise everything to UTC first**, and note how sure you are of each source's clock (clock drift and wrong time zones are common).

:::widget incident-timeline
:::

:::exercise
id: to-utc
title: Normalise timestamps to UTC
--- prompt
Write `to_utc(raw)` that converts these log timestamp formats into one UTC string `YYYY-MM-DD HH:MM:SS`:

- ISO with a `Z` suffix, with a space or a `T`: `2026-11-28 14:02:11Z`, `2026-11-29T02:15:09Z`
- US local time with an offset: `11/28/2026 09:05:40 AM -05:00`
- Unix epoch seconds: `1795874760`
--- starter
from datetime import datetime, timezone

def to_utc(raw: str) -> str:
    pass
--- solution
from datetime import datetime, timezone

def to_utc(raw: str) -> str:
    raw = raw.strip()
    if raw.isdigit():
        dt = datetime.fromtimestamp(int(raw), tz=timezone.utc)
    elif raw.endswith("Z"):
        dt = datetime.fromisoformat(raw[:-1].replace("T", " ")).replace(tzinfo=timezone.utc)
    else:
        dt = datetime.strptime(raw, "%m/%d/%Y %I:%M:%S %p %z")
    return dt.astimezone(timezone.utc).strftime("%Y-%m-%d %H:%M:%S")
--- tests
assert to_utc("2026-11-28 14:02:11Z") == "2026-11-28 14:02:11", "ISO with Z"
assert to_utc("2026-11-29T02:15:09Z") == "2026-11-29 02:15:09", "ISO with T and Z"
assert to_utc("11/28/2026 09:05:40 AM -05:00") == "2026-11-28 14:05:40", "Local time five hours behind UTC"
assert to_utc("11/30/2026 10:41:00 PM -05:00") == "2026-12-01 03:41:00", "Late evening local time is the next day in UTC"
assert to_utc("1795874760") == "2026-11-28 14:06:00", "Unix epoch seconds"
events = ["2026-12-01T03:58:30Z", "11/30/2026 11:12:02 PM -05:00", "11/28/2026 09:05:40 AM -05:00", "1795874760"]
assert sorted(events, key=to_utc) == ["11/28/2026 09:05:40 AM -05:00", "1795874760", "2026-12-01T03:58:30Z", "11/30/2026 11:12:02 PM -05:00"], "Sorting by UTC puts the exfiltration before the encryption"
--- hint
Handle three cases: all digits (epoch: `datetime.fromtimestamp(n, tz=timezone.utc)`), ends with Z (`fromisoformat` after removing the Z), otherwise `strptime` with `"%m/%d/%Y %I:%M:%S %p %z"`. Then convert to UTC and format.
:::

:::quiz
Q: In what order should you collect evidence from a live compromised machine?
+ Memory first, then disk, then remote logs and backups
- Disk first, then memory
- Backups first, because they're most complete
- It doesn't matter
E: Order of volatility: the most short-lived evidence first. Memory disappears when the machine stops.

Q: Why hash forensic images when you collect them?
+ To prove later that the evidence hasn't changed since collection
- To encrypt them
- To make them smaller
- To find malware
E: A matching SHA-256 hash shows integrity; the chain of custody shows who handled it.

Q: The EDR logs an RDP logon at 22:41 local time (UTC−5). The firewall logs a large upload at 03:58 UTC the next day. How many minutes after the logon did the upload happen?
= 17
H: Convert 22:41 at UTC−5 to UTC first by adding five hours.
E: 22:41 at UTC−5 is 03:41 UTC the next day, and 03:41 to 03:58 is 17 minutes. Read raw, the two events look five hours apart.
:::

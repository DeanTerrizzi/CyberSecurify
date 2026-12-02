---
id: hunting-in-data
title: Hunting in the Data
summary: Querying security data like a hunter: joins across sources, time windows, first-seen and rare-pair analysis, statistical outliers, and translating SQL into SIEM query languages.
minutes: 22
xp: 150
tags: threat hunting, sql, kql, spl, data analysis, siem
---

Hunting is mostly querying: asking precise questions of large datasets and following the answers. Every SIEM has its own language (Splunk's SPL, Microsoft's KQL, Elastic's ES|QL), but the moves are the same as SQL's, so this lesson uses SQL against the same tables as the log hunting lab: `auth`, `process` and `dns`.

:::widget log-hunting
:::

## Core moves

- **Filter and project**: `WHERE`, then pick the columns that matter.
- **Aggregate**: `GROUP BY` with `COUNT`, `COUNT(DISTINCT …)`, `MIN(time)` and `MAX(time)`.
- **Join across sources**: the process that ran, the DNS lookup it made, the logon that preceded it.
- **Time windows**: events within N minutes of each other.
- **First seen**: values never observed before a cutoff, such as a new domain, binary or admin.
- **Rare pairs**: parent-child process combinations that almost never occur (`winword.exe` → `powershell.exe`).
- **Outliers**: compare each entity with its own baseline (z-scores, percentiles) rather than one global threshold.

## The same question in three languages

Find Office applications spawning shells:

```sql
SELECT time, host, parent, image FROM process
WHERE parent IN ('winword.exe', 'excel.exe', 'outlook.exe')
  AND image IN ('powershell.exe', 'cmd.exe', 'wscript.exe', 'mshta.exe')
ORDER BY time;
```

```
DeviceProcessEvents
| where InitiatingProcessFileName in~ ("winword.exe", "excel.exe", "outlook.exe")
| where FileName in~ ("powershell.exe", "cmd.exe", "wscript.exe", "mshta.exe")
| project Timestamp, DeviceName, InitiatingProcessFileName, FileName
```

```
index=edr parent IN ("winword.exe","excel.exe","outlook.exe") image IN ("powershell.exe","cmd.exe","wscript.exe","mshta.exe")
| table _time host parent image | sort _time
```

## Working practices

- Start broad, then narrow; save intermediate results.
- Know your data's gaps: missing hosts, sampling, retention, clock skew.
- Keep hunts reproducible: notebooks or saved queries with notes, so the next hunter (or a detection rule) can rerun them.

:::exercise
id: sql-hunt
title: Hunt with SQL
--- prompt
Write two SQL queries as strings. The tables are `process(time, host, username, parent, image, cmdline)` and `dns(time, client, query, qtype)`; times are ISO strings.

- `OFFICE_SHELLS`: rows of `(time, host, parent, image)` where `parent` is `winword.exe`, `excel.exe` or `outlook.exe` and `image` is `powershell.exe`, `cmd.exe`, `wscript.exe` or `mshta.exe`, ordered by time.
- `NEW_DOMAINS`: the distinct `query` values whose **first** lookup is at or after the parameter `?` (a cutoff time) and that were looked up by at least 2 different clients, ordered by query. (Hint: `GROUP BY query HAVING ...`.)
--- starter
OFFICE_SHELLS = """
"""

NEW_DOMAINS = """
"""
--- solution
OFFICE_SHELLS = """
SELECT time, host, parent, image FROM process
WHERE parent IN ('winword.exe', 'excel.exe', 'outlook.exe')
  AND image IN ('powershell.exe', 'cmd.exe', 'wscript.exe', 'mshta.exe')
ORDER BY time
"""

NEW_DOMAINS = """
SELECT query FROM dns
GROUP BY query
HAVING MIN(time) >= ? AND COUNT(DISTINCT client) >= 2
ORDER BY query
"""
--- tests
import sqlite3
db = sqlite3.connect(":memory:")
db.execute("CREATE TABLE process (time TEXT, host TEXT, username TEXT, parent TEXT, image TEXT, cmdline TEXT)")
db.execute("CREATE TABLE dns (time TEXT, client TEXT, query TEXT, qtype TEXT)")
db.executemany("INSERT INTO process VALUES (?, ?, ?, ?, ?, ?)", [
    ("2026-11-28T14:05:40Z", "fin-ws-042", "r.okafor", "winword.exe", "powershell.exe", "powershell -enc SQBFAFgA"),
    ("2026-11-28T09:00:00Z", "ws-017", "pat", "explorer.exe", "powershell.exe", "powershell"),
    ("2026-11-29T10:12:00Z", "ws-142", "sam", "outlook.exe", "mshta.exe", "mshta http://x"),
    ("2026-11-29T11:00:00Z", "ws-017", "pat", "excel.exe", "splwow64.exe", "splwow64"),
])
db.executemany("INSERT INTO dns VALUES (?, ?, ?, ?)", [
    ("2026-11-01T08:00:00Z", "ws-017", "larkspur.example", "A"),
    ("2026-11-30T08:00:00Z", "ws-142", "larkspur.example", "A"),
    ("2026-11-28T14:06:00Z", "fin-ws-042", "cdn-update.example", "A"),
    ("2026-11-29T10:12:30Z", "ws-142", "cdn-update.example", "A"),
    ("2026-11-29T12:00:00Z", "ws-017", "one-off.example", "A"),
])
rows = db.execute(OFFICE_SHELLS).fetchall()
assert rows == [("2026-11-28T14:05:40Z", "fin-ws-042", "winword.exe", "powershell.exe"), ("2026-11-29T10:12:00Z", "ws-142", "outlook.exe", "mshta.exe")], "Office parents spawning shells, in time order"
new = [r[0] for r in db.execute(NEW_DOMAINS, ("2026-11-15T00:00:00Z",)).fetchall()]
assert new == ["cdn-update.example"], "First seen after the cutoff and on two hosts: the C2 domain"
--- hint
For new domains, group by `query` and filter the groups with `HAVING MIN(time) >= ? AND COUNT(DISTINCT client) >= 2`.
:::

:::quiz
Q: Why compare a user's activity with their own baseline rather than a global threshold?
+ Normal behaviour varies hugely between users and systems, so per-entity baselines expose genuine outliers
- Global thresholds are illegal
- Baselines use less storage
- It's the only thing SIEMs support
E: A backup server moving 2 TB nightly is normal; a receptionist's laptop doing it is not.

Q: Which query technique finds a brand-new command-and-control domain?
+ First-seen analysis: domains never looked up before a cutoff
- Counting the most common domains
- Sorting by domain name
- Filtering to A records only
E: New domains contacted by several hosts are especially interesting.

Q: Why do hunters record their queries and findings in notebooks or saved searches?
+ So hunts are reproducible and can be turned into detections or rerun later
- To slow down the hunt
- Because SIEMs delete queries
- For billing purposes
E: Documentation turns one-off insight into lasting capability.
:::

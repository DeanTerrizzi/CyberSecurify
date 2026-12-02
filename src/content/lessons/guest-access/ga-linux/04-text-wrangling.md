---
id: text-wrangling
title: Text Wrangling for Analysts
summary: grep, cut, awk, sort and uniq combined with pipes, and the same analysis in Python.
minutes: 16
xp: 80
tags: linux, grep, awk, pipes, python, log analysis
---

Most investigations come down to the same moves over and over: find the lines that matter, pull out a field, count, sort, compare. Unix pipes let you chain small tools to do exactly that, and Python does the same job when the data gets bigger or messier.

## The toolkit

| Tool | What it does | Example |
|---|---|---|
| `grep` | Keep lines matching a pattern | `grep "Failed password" auth.log` |
| `grep -o` | Print only the matching part | `grep -o "from [0-9.]*"` |
| `grep -v` | Keep lines that *don't* match | `grep -v 10.0.0.` |
| `cut` | Pick fields by a delimiter | `cut -d: -f1 /etc/passwd` |
| `awk` | Pick fields split on whitespace, filter | `awk '{print $1, $9}'` |
| `sort` / `sort -n` | Sort text / numbers | |
| `uniq -c` | Count *adjacent* duplicates (so sort first) | |
| `wc -l` | Count lines | |
| `head` / `tail` | First or last lines; `tail -f` follows a live log | |

The pipe `|` sends one command's output into the next. The classic "who is attacking us" pipeline:

```
grep "Failed password" auth.log | grep -o "from [0-9.]*" | sort | uniq -c | sort -n
```

:::callout warning cut versus awk
syslog pads single-digit days with two spaces ("Dec  1"), so `cut -d' '` finds an empty field and every later field number shifts by one. `awk` splits on runs of whitespace, so it is usually the safer choice for log files.
:::

## The same thing in Python

When logs are huge, come from several sources, or need real logic (sessions, time windows), analysts switch to Python. Regular expressions and `collections.Counter` do the heavy lifting.

:::exercise
id: top-failed-ips
title: Rank the attackers
--- prompt
Write `top_failed_ips(log, n)` that returns the `n` source IPs with the most `Failed password` lines, as a list of `(ip, count)` tuples, highest count first. Break ties by IP address in ascending (string) order. Lines look like:

`Dec  1 03:10:02 web01 sshd[811]: Failed password for root from 203.0.113.7 port 51022 ssh2`
--- starter
import re
from collections import Counter

def top_failed_ips(log: str, n: int) -> list:
    pass
--- solution
import re
from collections import Counter

def top_failed_ips(log: str, n: int) -> list:
    ips = re.findall(r"Failed password for .*? from (\d+\.\d+\.\d+\.\d+)", log)
    counts = Counter(ips)
    return sorted(counts.items(), key=lambda kv: (-kv[1], kv[0]))[:n]
--- tests
log = "\n".join([
    "Dec  1 03:10:02 web01 sshd[811]: Failed password for root from 203.0.113.7 port 51022 ssh2",
    "Dec  1 03:10:04 web01 sshd[811]: Failed password for invalid user admin from 203.0.113.7 port 51023 ssh2",
    "Dec  1 03:11:40 web01 sshd[830]: Accepted publickey for deploy from 10.0.0.5 port 40112 ssh2",
    "Dec  1 03:12:01 web01 sshd[841]: Failed password for alice from 198.51.100.23 port 60001 ssh2",
    "Dec  1 03:12:09 web01 sshd[845]: Failed password for bob from 198.51.100.9 port 60002 ssh2",
    "Dec  1 03:12:10 web01 sshd[845]: Failed password for root from 203.0.113.7 port 60003 ssh2",
])
assert top_failed_ips(log, 1) == [("203.0.113.7", 3)], "203.0.113.7 failed three times, including the 'invalid user' line"
assert top_failed_ips(log, 3) == [("203.0.113.7", 3), ("198.51.100.23", 1), ("198.51.100.9", 1)], "Ties are broken by IP string order"
assert top_failed_ips("", 5) == [], "No failures, no results"
assert all(ip != "10.0.0.5" for ip, _ in top_failed_ips(log, 10)), "Accepted logins are not failures"
--- hint
A regex like `Failed password for .*? from (\d+\.\d+\.\d+\.\d+)` captures the IP from both normal and "invalid user" lines. Sort with a key of `(-count, ip)`.
:::

:::quiz
Q: Why must you `sort` before `uniq -c`?
+ uniq only collapses adjacent duplicate lines
- uniq needs sorted input to run at all
- sort removes duplicates
- It doesn't matter
E: uniq compares each line with the one before it, so identical lines must be next to each other.

Q: Which command prints the first field of every line of /etc/passwd (the user names)?
+ cut -d: -f1 /etc/passwd
- grep -f1 /etc/passwd
- sort -f1 /etc/passwd
- head -1 /etc/passwd
E: /etc/passwd fields are separated by colons; field 1 is the user name.

Q: You want only the lines of a log that do NOT contain your scanner's IP. Which grep option?
- -o
+ -v
- -c
- -n
E: -v inverts the match.
:::

---
id: injection
title: Injection Attacks
summary: SQL, command and template injection, why they all share one root cause, and the fix that actually works.
minutes: 18
xp: 100
tags: sql injection, command injection, owasp, secure coding
---

Injection happens whenever **untrusted data is mixed into code** that an interpreter then runs: a SQL query, a shell command, a template, an LDAP filter. The data stops being data and becomes instructions. It has been in every OWASP Top 10 since the list began.

## SQL injection

The vulnerable pattern is gluing strings together:

```python
query = f"SELECT * FROM users WHERE name = '{name}' AND password_hash = '{pw}'"
```

Input of `admin'--` closes the quote and comments out the rest, logging in as admin without a password. A `UNION SELECT` can pull data from other tables, and some databases let attackers read files or run commands. Try it against a real SQLite database:

:::widget sql-injection
{"mode": "login"}
:::

**The fix is parameterised queries** (prepared statements): the query's structure is sent separately from the values, so input can never change the structure:

```python
db.execute("SELECT * FROM users WHERE name = ? AND password_hash = ?", (name, pw))
```

Escaping quotes by hand, blocklisting words like `UNION`, and client-side validation all fail sooner or later. ORMs help, until someone uses their raw-query escape hatch with string formatting.

## Other injections

- **Command injection**: user input reaches a shell (`os.system(f"ping {host}")`), so `; cat /etc/passwd` runs a second command. Fix: avoid the shell, pass arguments as a list, and validate strictly.
- **Template injection (SSTI)**: user input is treated as a template (`{{7*7}}` renders `49`), which in many engines leads to code execution.
- **LDAP, XPath and NoSQL injection**: the same root cause in other query languages.

:::callout key One root cause, one principle
Keep code and data apart: use APIs that separate them (parameters, argument lists, auto-escaping templates) instead of building strings.
:::

:::exercise
id: fix-sqli
title: Fix the SQL injection
--- prompt
This login check is vulnerable. Rewrite `find_user(db, username, password_hash)` so it uses a **parameterised query** and returns the matching `(id, username, role)` row or `None`. The hidden tests replay real injection payloads.
--- starter
def find_user(db, username, password_hash):
    q = f"SELECT id, username, role FROM users WHERE username = '{username}' AND password_hash = '{password_hash}'"
    return db.execute(q).fetchone()
--- solution
def find_user(db, username, password_hash):
    q = "SELECT id, username, role FROM users WHERE username = ? AND password_hash = ?"
    return db.execute(q, (username, password_hash)).fetchone()
--- tests
import sqlite3
db = sqlite3.connect(":memory:")
db.execute("CREATE TABLE users (id INTEGER, username TEXT, password_hash TEXT, role TEXT)")
db.executemany("INSERT INTO users VALUES (?, ?, ?, ?)", [(1, "admin", "h-admin", "admin"), (2, "alice", "h-alice", "user"), (3, "o'brien", "h-ob", "user")])
assert find_user(db, "alice", "h-alice") == (2, "alice", "user"), "A correct login must still work"
assert find_user(db, "alice", "wrong") is None, "A wrong password fails"
assert find_user(db, "admin'--", "anything") is None, "admin'-- must not log in as admin"
assert find_user(db, "x", "' OR '1'='1") is None, "' OR '1'='1 must not match everyone"
assert find_user(db, "o'brien", "h-ob") == (3, "o'brien", "user"), "Names containing a quote must work too"
--- hint
Use `?` placeholders in the SQL and pass the values as a tuple: `db.execute(q, (username, password_hash))`.
:::

:::quiz
Q: What is the root cause shared by SQL, command and template injection?
+ Untrusted data is mixed into code that an interpreter runs
- Weak passwords
- Missing encryption
- Outdated browsers
E: The interpreter can't tell where the developer's code ends and the attacker's data begins.

Q: Which is the reliable fix for SQL injection?
- Removing the word UNION from input
- Escaping single quotes by hand
+ Parameterised queries (prepared statements)
- Validating input in JavaScript
E: Parameters keep structure and data separate, so input can't change the query.

Q: An app runs `os.system("ping " + host)`. Which input demonstrates command injection?
+ 8.8.8.8; cat /etc/passwd
- 8.8.8.8
- ping 8.8.8.8
- ' OR '1'='1
E: The semicolon ends the ping command and starts a new one in the shell.
:::

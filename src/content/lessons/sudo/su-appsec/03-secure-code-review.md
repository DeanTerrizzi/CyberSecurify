---
id: secure-code-review
title: Secure Code Review
summary: Reading code like an attacker (sources, sinks and trust), what static analysis can and can't do, writing your own rule, and reviewing AI-generated code.
minutes: 19
xp: 110
tags: code review, sast, semgrep, codeql, appsec, ai
---

Secure code review finds what testing misses: logic flaws, missing authorisation, dangerous patterns that only trigger in odd cases. It's also the core skill of AppSec interviews ("here's some code, what's wrong with it?"). Practise on the **Spot the Vulnerability** drill in Interview Prep.

## How to read code like an attacker

1. **Understand the feature first**: what is it for, who calls it, what's valuable?
2. **Find the sources**: everything an attacker controls: parameters, headers, cookies, file uploads, webhooks, data from other services, even database rows other users wrote.
3. **Find the sinks**: places where data becomes dangerous: SQL queries, shell commands, HTML output, file paths, redirects, deserialisation, template rendering, outbound requests.
4. **Trace source to sink**: is there validation, encoding or parameterisation on every path?
5. **Check the controls that aren't there**: authorisation on every endpoint and object, rate limits, CSRF protection, audit logging.
6. **Read the edges**: error handling, timeouts, integer limits, concurrency (two requests at once), defaults.

## Static analysis

**SAST** tools automate parts of this. Pattern matchers like **Semgrep** are fast and easy to customise; **CodeQL** treats code as a database you can query, with data-flow (taint) tracking from sources to sinks. Both produce false positives (flagging safe code) and false negatives (missing real bugs, especially logic flaws and missing checks). The highest-value use is often **custom rules** for your own codebase's dangerous patterns, run on every pull request.

:::exercise
id: sqli-rule
title: Write a SQL injection detection rule
--- prompt
Write `find_sqli(code)` that parses Python source with the `ast` module and returns the sorted line numbers of every `.execute(...)` call whose **first argument** is built dynamically: an f-string, string concatenation (`+`), `%` formatting, or a `.format(...)` call. Calls that pass a plain string literal (with parameters as a second argument) are safe.
--- starter
import ast

def find_sqli(code: str) -> list:
    pass
--- solution
import ast

def _dynamic(node) -> bool:
    if isinstance(node, ast.JoinedStr):
        return True
    if isinstance(node, ast.BinOp) and isinstance(node.op, (ast.Add, ast.Mod)):
        return True
    if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.func.attr == "format":
        return True
    return False

def find_sqli(code: str) -> list:
    lines = []
    for node in ast.walk(ast.parse(code)):
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.func.attr == "execute" and node.args:
            if _dynamic(node.args[0]):
                lines.append(node.lineno)
    return sorted(lines)
--- tests
src = '''
def get_user(db, name):
    return db.execute(f"SELECT * FROM users WHERE name = '{name}'").fetchone()

def get_order(db, oid):
    return db.execute("SELECT * FROM orders WHERE id = ?", (oid,)).fetchone()

def search(cur, term):
    cur.execute("SELECT * FROM products WHERE title LIKE '%" + term + "%'")

def legacy(cur, uid):
    cur.execute("DELETE FROM sessions WHERE uid = %s" % uid)

def newer(cur, uid):
    cur.execute("SELECT * FROM t WHERE uid = {}".format(uid))

def ok_percent(cur, uid):
    cur.execute("SELECT * FROM t WHERE uid = %s", (uid,))
'''
assert find_sqli(src) == [3, 9, 12, 15], "Flag the f-string, concatenation, % formatting and .format() calls only"
assert find_sqli("x = 1") == [], "Nothing to find"
--- hint
Walk the tree with `ast.walk`, find `ast.Call` nodes whose `func` is an `ast.Attribute` named `execute`, and inspect `node.args[0]`: `ast.JoinedStr` is an f-string, `ast.BinOp` with `Add` or `Mod` is concatenation or % formatting.
:::

## Reviewing AI-generated code

AI coding assistants now write a large share of new code, and they reproduce insecure patterns from their training data. In a well-known 2021 NYU study, about 40% of the programs GitHub Copilot generated for security-relevant scenarios contained vulnerabilities. The tools have improved since, but the lesson stands: **review generated code at least as carefully as a junior colleague's**. Watch especially for invented (hallucinated) package names (attackers register them: "slopsquatting"), outdated crypto, missing authorisation checks, and disabled certificate validation.

:::quiz
Q: In secure code review, what is a "sink"?
+ A place where data can cause harm, such as a SQL query, shell command or HTML output
- Where user input enters the program
- A logging function
- A unit test
E: Trace attacker-controlled sources to dangerous sinks.

Q: Which bug is SAST least likely to find?
+ A missing ownership check that lets users read each other's invoices
- String-concatenated SQL
- A hard-coded password
- Use of MD5 for passwords
E: Missing authorisation is a logic flaw: there's nothing wrong in the code that exists, the check just isn't there.

Q: An AI assistant suggests `pip install fastapi-auth-helperz`. What should you check first?
+ That the package really exists, is the one you expect, and is maintained, since hallucinated names get registered by attackers
- Nothing, AI suggestions are vetted
- Only its licence
- Whether it has a logo
E: Slopsquatting exploits package names that AI tools invent.
:::

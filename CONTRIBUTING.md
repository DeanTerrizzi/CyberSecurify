# Contributing to CyberSecurify

Thanks for helping CyberSecurify grow! Most contributions are **content** (lessons, problems, flashcards, CTF challenges and labs), and the formats are designed to be easy to write in plain Markdown.

## Ground rules for content

- **Correct first.** Every number, command, event ID and claim should be checkable. Run the validators (below) and double-check arithmetic in quiz answers. Name the source for statistics and incidents (who published it, and when).
- **Teach by doing.** Each lesson needs at least one quiz; most should include a lab, a shell scenario or a coding exercise.
- **Be honest about uncertainty.** Security moves fast. Date your facts ("in 2026…"), phrase job-market statements carefully, and prefer primary sources (standards bodies, vendors' own advisories, official exam objectives). Never promise jobs or outcomes.
- **Write in your own words.** Don't paste text from books, courses, standards or blog posts.
- **Escape dollar signs** used as currency: write `\$100`, not `$100` (an unescaped `$` starts maths). This applies inside exercise test messages too.
- **No maths in `##` headings** (headings become the table of contents).

## Safety rules

CyberSecurify teaches attacks so people can defend against them. Every contribution must keep it that way:

- **Simulate, don't arm.** Attacks happen inside the app's own labs and simulations. No working malware, no weaponised exploits for unpatched software, no instructions aimed at real targets.
- **Use fictional targets.** Organisations and people are fictional (for example *Larkspur Labs*). Use `*.example` domains (RFC 2606) and the documentation IP ranges `192.0.2.0/24`, `198.51.100.0/24` and `203.0.113.0/24` (RFC 5737). Real companies appear only when a lesson discusses a public incident.
- **Defang indicators** in prose where they could be clicked: `hxxp://evil[.]example`.
- **Teach authorisation.** Offensive lessons and challenges should remind learners to test only what they own or have written permission to test.
- **Watch for antivirus false positives.** Don't include real malware samples, real shellcode or the EICAR test string. The Windows release is scanned with Microsoft Defender; if your content trips it, rephrase rather than obfuscate.

## Lessons

Lessons live at `src/content/lessons/<track>/<module>/NN-slug.md` and are ordered by file name within a module. Tracks and modules are declared in `src/content/curriculum.ts`.

```markdown
---
id: my-lesson-id            # unique and stable: progress is stored against it
title: My Lesson Title
summary: One sentence shown on cards and in search.
minutes: 15
xp: 80
tags: kerberos, active directory
added: 0.2.0                 # lessons from the newest version get a NEW badge
---

Markdown with inline maths such as $2^{128}$ and display maths:

$$\text{ALE} = \text{SLE} \times \text{ARO}$$
```

A line that holds nothing but `$$ … $$` is rendered as a centred display equation. Use single `$` for maths inside a sentence.

### Directives

**Callouts**: variants `tip`, `note`, `warning`, `key`, `interview`, `example`, `history`, `formula`. An optional title follows the variant.

```markdown
:::callout interview Interview insight
Walk through the detection lifecycle: technique, data source, logic, testing, tuning.
:::
```

**Embedded labs**: any id from `src/widgets/registry.ts`, with optional JSON settings:

```markdown
:::widget shell
{"scenario": "privesc"}
:::

:::widget encoding-workbench
{"input": "Q1l7Li4ufQ==", "op": "from-base64"}
:::
```

Tests check that every setting you pass is one the lab understands (shell scenarios, workbench operations, C sandbox examples, SQL lab modes).

**Collapsible sections:**

```markdown
:::reveal Show the full attack chain
...
:::
```

**Quizzes**: one block can hold several questions:

```markdown
:::quiz
Q: How many usable hosts does a /27 have?
= 30
E: 2^5 = 32 addresses, minus network and broadcast.

Q: Which help against CSRF? (Select all that apply.)
+ SameSite cookies
+ Anti-CSRF tokens
- Output encoding
H: Think about what the attacker's site can and can't do.
E: Output encoding stops XSS, not CSRF.
:::
```

| Line | Meaning |
|---|---|
| `Q:` | Starts a question (the prompt may continue on following lines) |
| `+ ` / `- ` | Correct / incorrect choice (several `+` lines make it multi-select) |
| `= value` | Numeric answer. Accepts expressions like `2^16` or `12*1024`. Optional tolerance: `= 71.45 ~ 0.1` (absolute) or `= 241.7 ~ 2%` (relative). Default tolerance is 0.5% relative. |
| `H:` | Optional hint |
| `E:` | Explanation shown after answering |

Choices are displayed in a stable shuffled order (numeric choices are sorted; "…of the above" stays last).

### Coding exercises

**Python** runs locally in Pyodide. Bundled packages load automatically when imported, including `cryptography`, `pycryptodome`, `bcrypt`, `argon2-cffi`, `PyNaCl`, NumPy and `lxml`; `sqlite3` is built in. Packet libraries such as scapy aren't practical in the browser: build packets with `struct` instead.

```markdown
:::exercise
id: fix-sqli
title: Fix the SQL injection
--- prompt
Rewrite `find_user(db, username, password_hash)` to use a parameterised query.
--- starter
def find_user(db, username, password_hash):
    q = f"SELECT id FROM users WHERE username = '{username}' AND password_hash = '{password_hash}'"
    return db.execute(q).fetchone()
--- solution
def find_user(db, username, password_hash):
    return db.execute("SELECT id FROM users WHERE username = ? AND password_hash = ?", (username, password_hash)).fetchone()
--- tests
import sqlite3
db = sqlite3.connect(":memory:")
db.execute("CREATE TABLE users (id INTEGER, username TEXT, password_hash TEXT)")
db.execute("INSERT INTO users VALUES (1, 'admin', 'h')")
assert find_user(db, "admin'--", "x") is None, "admin'-- must not log in"
--- hint
Use `?` placeholders and pass the values as a tuple.
:::
```

**C and C++** exercises add `lang: c` (or `lang: cpp`) to the header and are compiled on [Compiler Explorer](https://godbolt.org) after the learner opts in. Tests are plain statements (the harness wraps them in `main`, so don't define one) using `CY_CHECK(condition, "message")` and `CY_CLOSE(a, b, tolerance, "message")`. By default they run at `-O1` with `-g -fsanitize=address,undefined`, so memory errors fail loudly; override with a `flags:` line using only allowlisted flags. Include the headers your code needs: the test harness's own includes come after your code.

Tests are plain `assert`s (Python) or `CY_CHECK`s (C) with helpful messages; the learner sees the first failing message. Make sure the **starter fails** and the **solution passes**: `npm run check:exercises` verifies both. Use fixed random seeds so tests are deterministic, and keep runtimes to a few seconds.

## Practice problems

Problems live in `src/content/problems/NN-topic.md` (topics are listed in `PROBLEM_TOPICS` in `curriculum.ts`):

```markdown
:::problem
id: net-27-hosts
title: Usable hosts in a /27
difficulty: 1                 # 1 Easy · 2 Medium · 3 Hard · 4 Expert
tags: subnetting, ipv4
answer: 30                    # numeric answer; omit for open-ended problems
tolerance: 1%                 # optional: absolute, or relative like 1%
--- prompt
How many usable host addresses does a /27 provide?
--- hint
A /27 leaves 5 host bits.
--- solution
2^5 = 32 addresses, minus network and broadcast: 30.
:::
```

- **Multiple choice:** add a `--- choices` section with `+`/`-` lines (exactly one `+`).
- **Open-ended** (explain your reasoning): omit `answer`; learners reveal the model answer and self-grade.
- **Coding challenges:** add `--- starter`, `--- reference` (the reference solution) and `--- tests` sections.

Mock interviews draw from numeric and multiple-choice problems of difficulty 1 to 3, so keep each topic stocked with gradable questions.

## CTF challenges

Challenges live in `src/content/ctf/NN-category.md` (categories are listed in `CTF_CATEGORIES`). They use the problem format with a `flag:` header, and ids must start with `ctf-`:

```markdown
:::problem
id: ctf-web-union
title: UNION station
difficulty: 2                 # points: 100 · 200 · 300 · 500
tags: sql injection, union
flag: CY{un10n_s3l3ct_th3_s3cr3ts}
--- prompt
The product search is injectable. Find the hidden table and read the flag.

:::widget sql-injection
{"mode": "search"}
:::
--- hint
SQLite lists every table in sqlite_master.
--- solution
How it's solved, step by step, and what the lesson is.
:::
```

- Flags look like `CY{...}` with no spaces.
- **Every flag must be derivable** from the prompt or the lab, and must not appear in the prompt itself (tests check this). Generate challenge data with a script that also solves it, so the flag is guaranteed to be recoverable.
- Prompts can embed labs, including the Linux shell's scenarios. Give at least one hint and a solution that explains the defence, not just the answer.

## Flashcards

Decks live in `src/content/flashcards/NN-name.md`:

```markdown
---
id: ports
title: Ports & Protocols
description: The ports every analyst recognises on sight.
icon: Network
---

Q: TCP 445
A: **SMB**: Windows file sharing. Never expose it to the internet.
```

Card progress is keyed on the deck id and the question text, so rewording a question resets that card's schedule. Icons must exist in `src/content/icons.tsx` (tests check this).

## The Job Market Radar

`src/content/market.ts` holds the job-market snapshot. Every statistic needs a `source` entry with a publisher, date and URL, and the numbers must match the source exactly. Set `preparedFor` to the release you're preparing: a test fails if it doesn't match the newest entry in `src/content/releases.ts`.

## Labs

1. Add metadata (id, title, description, category, icon, experiments, related lesson ids) to `src/widgets/registry.ts`.
2. Put the logic in `src/lib/sec/` (or `src/lib/shell/` for shell scenarios) with unit tests in `tests/`, then implement the component in the appropriate `src/widgets/labs/*.tsx` file using `LabFrame`. Accept a `compact` prop for lesson embedding, and read lesson settings with the helpers in `src/widgets/common.tsx`.
3. Register it in `src/widgets/index.tsx` (a test checks the registry and the component map agree).

Labs must stay honest: if a simplification changes what the learner would see in a real system, say so in the lab's note.

## Before you open a pull request

```bash
npm run typecheck
npm test                    # parses all content, compiles every LaTeX expression, checks quizzes, links, icons and lab settings
npm run check:exercises     # runs every coding exercise (Python in Pyodide, C on Compiler Explorer)
npm run dev                 # look at your content in the app
```

Then add a line to `src/content/changelog.md` describing your addition.

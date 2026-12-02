---
id: patch-diffing-and-variants
title: Patch Diffing and Variant Analysis
summary: How attackers turn security patches into exploits within days, binary diffing, incomplete fixes, and hunting for sibling bugs with code queries, with a variant hunt across a codebase.
minutes: 21
xp: 150
tags: patch diffing, variant analysis, n-day, codeql, vulnerability research
---

Every security patch is also a map. The moment a fix ships, attackers (and researchers) can compare the old and new versions, find exactly what changed, and work back to the vulnerability. Defenders who understand this patch faster; researchers who master it find the bugs the patch missed.

## Patch diffing

- Compare the vulnerable and fixed builds: source diffs when the code is open, **binary diffing** tools (BinDiff, Diaphora, Ghidra's version tracking) when it isn't.
- Look for the tell-tale shapes of fixes: a new bounds check, a changed integer type, an added lock, a reference count increment, a validation of a length field.
- From the fixed function, reason backwards: what input reaches it, and what did the missing check allow?

The window between patch and exploitation keeps shrinking. Mandiant's analysis of vulnerabilities exploited in 2023 put the average **time-to-exploit at about five days**, and many edge-device flaws are exploited within hours of disclosure. That's why the vulnerability management lessons put known-exploited, internet-facing bugs first.

## Incomplete fixes and variants

Fixes are often narrow: they block the reported input, not the underlying bug class. Google Project Zero found that **17 of the 41** zero-days detected in the wild in 2022 were variants of previously known vulnerabilities, some of them incompletely patched just months before. **Variant analysis** asks: where else does this mistake occur?

- In the same function or file (other paths to the same sink).
- In sibling code written by the same team, or copied from it.
- In other projects using the same pattern or library.

Tools: **CodeQL** (query the code as a database, as GitHub Security Lab does), **Semgrep** (fast pattern rules), and plain `grep` plus careful reading. Report all the variants together, so the vendor fixes the class.

:::exercise
id: yaml-variants
title: Hunt for unsafe YAML loading
--- prompt
A bug report showed that `yaml.load()` without a safe loader allows code execution in one service. Write `variants(files)` that finds the **same bug everywhere** in a codebase. `files` maps file names to Python source. Using `ast`, find calls to PyYAML's `load` function, however it was imported (`import yaml`, `import yaml as y`, `from yaml import load` or `from yaml import load as l`), that don't pass `Loader=` set to `SafeLoader` or `CSafeLoader` (as a name or an attribute like `yaml.SafeLoader`). Return a sorted list of `(file, line)`.
--- starter
import ast

def variants(files: dict) -> list:
    pass
--- solution
import ast

SAFE = {"SafeLoader", "CSafeLoader"}

def _is_safe(call: ast.Call) -> bool:
    for kw in call.keywords:
        if kw.arg == "Loader":
            v = kw.value
            name = v.attr if isinstance(v, ast.Attribute) else v.id if isinstance(v, ast.Name) else None
            return name in SAFE
    return False

def variants(files: dict) -> list:
    out = []
    for fname, src in files.items():
        tree = ast.parse(src)
        modules, funcs = set(), set()
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for a in node.names:
                    if a.name == "yaml":
                        modules.add(a.asname or "yaml")
            elif isinstance(node, ast.ImportFrom) and node.module == "yaml":
                for a in node.names:
                    if a.name == "load":
                        funcs.add(a.asname or "load")
        for node in ast.walk(tree):
            if not isinstance(node, ast.Call):
                continue
            f = node.func
            hit = (isinstance(f, ast.Attribute) and f.attr == "load" and isinstance(f.value, ast.Name) and f.value.id in modules) or (isinstance(f, ast.Name) and f.id in funcs)
            if hit and not _is_safe(node):
                out.append((fname, node.lineno))
    return sorted(out)
--- tests
files = {
    "billing/config.py": "import yaml\n\ndef read(p):\n    return yaml.load(open(p))\n",
    "billing/safe.py": "import yaml\n\ndef read(p):\n    return yaml.load(open(p), Loader=yaml.SafeLoader)\n",
    "reports/loader.py": "import yaml as y\n\ndef parse(s):\n    return y.load(s, Loader=y.Loader)\n",
    "api/settings.py": "from yaml import load as L, SafeLoader\n\ncfg = L(open('a.yml'), Loader=SafeLoader)\nraw = L(open('b.yml'))\n",
    "tools/ok.py": "import yaml\nimport json\n\nx = yaml.safe_load('a: 1')\ny = json.load(open('c.json'))\n",
    "tools/fast.py": "import yaml\n\nd = yaml.load(data, Loader=yaml.CSafeLoader)\n",
}
assert variants(files) == [("api/settings.py", 4), ("billing/config.py", 4), ("reports/loader.py", 4)], "Three variants, found through aliases; safe loaders and json.load are ignored"
--- hint
Walk each file twice: first record the names `yaml` was imported as and the names `load` was imported as, then check every call. A call is safe only if it has a `Loader` keyword naming `SafeLoader` or `CSafeLoader`.
:::

:::quiz
Q: Why do attackers diff security patches?
+ The changes reveal the vulnerability, which lets them build exploits for systems that haven't patched yet
- To check the patch compiles
- To improve performance
- Patches contain the exploit code
E: Patch-to-exploit times are now measured in days.

Q: What is variant analysis?
+ Searching for other instances of a known bug pattern in the same or related code
- Testing different versions of an exploit
- Comparing antivirus products
- Rotating encryption keys
E: Fixing one instance while siblings remain leaves the door open.

Q: A fix adds a check that rejects one specific malicious input string. What should worry you?
+ The fix may block the reported input without fixing the underlying bug, leaving variants exploitable
- Nothing, the bug is fixed
- The fix is too broad
- It will slow down the program
E: Good fixes address the root cause and the whole class.
:::

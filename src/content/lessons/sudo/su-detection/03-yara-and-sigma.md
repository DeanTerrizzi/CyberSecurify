---
id: yara-and-sigma
title: YARA and Sigma Rules
summary: The two shared languages of detection: YARA for files and memory, Sigma for logs, with a working Sigma matcher of your own.
minutes: 19
xp: 110
tags: yara, sigma, detection engineering, malware, siem
---

Detection content is shared across the industry in a few common formats. Two matter most: **YARA** for matching files and memory, and **Sigma** for matching log events.

## YARA: patterns in files and memory

A YARA rule names strings or byte patterns and a condition:

```
rule Larkspur_Loader
{
    meta:
        description = "Loader seen in the fin-ws-042 incident"
        author = "IR team"
    strings:
        $mz = { 4D 5A }                       // "MZ" header
        $s1 = "lkd_encrypt_start" ascii
        $s2 = "/gate.php?id=" ascii wide
        $hex = { 6A 40 68 00 30 00 00 ?? ?? }  // ?? are wildcards
    condition:
        $mz at 0 and filesize < 2MB and 2 of ($s*, $hex)
}
```

Analysts use YARA to classify malware samples, sweep file servers and endpoints for a family seen in an incident, and scan memory for in-memory implants. Good rules balance specificity (unique strings from the malware's code, not common library text) against brittleness (one recompile shouldn't break them).

## Sigma: generic log detections

**Sigma** is to logs what YARA is to files: a vendor-neutral YAML format that converts (with pySigma) into Splunk, Microsoft Sentinel KQL, Elastic and other query languages. Thousands of community rules are public.

```yaml
title: Encoded PowerShell launched by an Office application
logsource:
  product: windows
  category: process_creation
detection:
  selection:
    ParentImage|endswith:
      - '\winword.exe'
      - '\excel.exe'
    Image|endswith: '\powershell.exe'
    CommandLine|contains:
      - ' -enc '
      - ' -EncodedCommand '
  filter:
    User|startswith: 'SYSTEM'
  condition: selection and not filter
level: high
tags:
  - attack.execution
  - attack.t1059.001
```

The rules of the detection block: fields in a selection are **ANDed**; a list of values for one field is **ORed**; modifiers such as `contains`, `startswith` and `endswith` change how values match, and matching is **case-insensitive**.

:::exercise
id: sigma-matcher
title: Build a tiny Sigma engine
--- prompt
Write `matches(event, selection)` and `evaluate(event, rule)`.

- `selection` maps keys like `"Image|endswith"` (or plain `"User"` for an exact match) to a string or a list of strings. All keys must match (AND); for a list, any value may match (OR). Supported modifiers: `contains`, `startswith`, `endswith`. Comparisons are case-insensitive; a missing field never matches.
- `rule` is a dict with `"selection"`, an optional `"filter"`, and `"condition"`, which is either `"selection"` or `"selection and not filter"`.
--- starter
def matches(event: dict, selection: dict) -> bool:
    pass

def evaluate(event: dict, rule: dict) -> bool:
    pass
--- solution
def _one(value: str, op: str, want: str) -> bool:
    v, w = value.lower(), want.lower()
    if op == "contains":
        return w in v
    if op == "startswith":
        return v.startswith(w)
    if op == "endswith":
        return v.endswith(w)
    return v == w

def matches(event: dict, selection: dict) -> bool:
    for key, wanted in selection.items():
        field, _, op = key.partition("|")
        if field not in event:
            return False
        options = wanted if isinstance(wanted, list) else [wanted]
        if not any(_one(str(event[field]), op, w) for w in options):
            return False
    return True

def evaluate(event: dict, rule: dict) -> bool:
    hit = matches(event, rule["selection"])
    if rule["condition"] == "selection and not filter":
        return hit and not matches(event, rule.get("filter", {}))
    return hit
--- tests
rule = {
    "selection": {
        "ParentImage|endswith": ["\\winword.exe", "\\excel.exe"],
        "Image|endswith": "\\powershell.exe",
        "CommandLine|contains": [" -enc ", " -EncodedCommand "],
    },
    "filter": {"User|startswith": "SYSTEM"},
    "condition": "selection and not filter",
}
bad = {"ParentImage": "C:\\Program Files\\Microsoft Office\\WINWORD.EXE", "Image": "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe", "CommandLine": "powershell.exe -nop -enc SQBFAFgA", "User": "LARKSPUR\\r.okafor"}
assert evaluate(bad, rule), "Word spawning encoded PowerShell matches (case-insensitive)"
assert not evaluate({**bad, "ParentImage": "C:\\Windows\\explorer.exe"}, rule), "Wrong parent"
assert not evaluate({**bad, "CommandLine": "powershell.exe -File report.ps1"}, rule), "No encoded command"
assert not evaluate({**bad, "User": "SYSTEM"}, rule), "The filter excludes SYSTEM"
assert not evaluate({k: v for k, v in bad.items() if k != "CommandLine"}, rule), "A missing field never matches"
assert evaluate({"User": "Admin"}, {"selection": {"User": "admin"}, "condition": "selection"}), "Plain keys are exact, case-insensitive matches"
--- hint
Split each key on `|` with `key.partition("|")`. Normalise single values into a one-item list. Every key must have at least one matching value.
:::

:::quiz
Q: In a Sigma selection, how are two different fields combined?
+ AND: both must match
- OR: either may match
- XOR
- Only the first is used
E: Fields are ANDed; a list of values for one field is ORed.

Q: What makes a good YARA string?
+ Something unique to the malware's own code or configuration, not common library or compiler text
- The string "This program cannot be run in DOS mode"
- The file name
- Any long string
E: Common strings appear in thousands of legitimate files and cause false positives.

Q: Why write detections in Sigma rather than directly in one SIEM's query language?
+ Sigma rules are portable: they convert to many SIEMs and can be shared across organisations
- Sigma runs faster
- SIEMs can't run their own languages
- Sigma encrypts logs
E: Portability lets teams share and reuse detections.
:::

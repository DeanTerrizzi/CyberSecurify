---
id: cicd-and-supply-chain
title: CI/CD and Software Supply Chain Security
summary: How attackers compromise dependencies, build systems and pipelines, and the defences: pinning, provenance, SBOMs, signing and least-privilege CI.
minutes: 20
xp: 120
tags: supply chain, ci/cd, sbom, slsa, sigstore, github actions
---

Software Supply Chain Failures sits at A03 in the OWASP Top 10:2025, and for good reason: compromise one widely used component or build system, and you compromise everyone downstream at once.

## The incidents that shaped the field

- **SolarWinds (2020)**: attackers compromised the build system and inserted a backdoor into signed updates of the Orion product, which thousands of customers installed.
- **Codecov (2021)**: a modified upload script in CI pipelines sent customers' environment variables (including secrets) to the attackers.
- **3CX (2023)**: a trojanised desktop app, itself caused by an employee installing compromised software from *another* vendor: a supply-chain attack cascading into a second one.
- **XZ Utils (2024)**: an attacker spent about two years earning maintainer trust in a compression library, then hid a backdoor targeting SSH servers in release tarballs. It was caught by chance, when an engineer investigated why SSH logins had become half a second slower.
- **tj-actions/changed-files (2025)**: a popular GitHub Action was compromised and its version tags pointed at malicious code that dumped CI secrets into build logs, affecting every workflow that referenced it by tag.

## Attack techniques

- **Typosquatting** and **slopsquatting**: malicious packages named like popular ones, or like names AI assistants hallucinate.
- **Dependency confusion**: publishing a public package with the same name as a company's internal one, so build tools fetch the attacker's version.
- **Account takeover or malicious maintainers** of legitimate packages.
- **Poisoned pipeline execution**: getting attacker code to run in CI (for example through pull requests from forks) to steal secrets or tamper with artifacts.
- **Mutable references**: tags and "latest" versions that can be repointed after you've reviewed them.

## Defences

- **Pin** dependencies with lockfiles and hashes; pin CI actions to **full commit SHAs**, not tags.
- **Least-privilege CI**: minimal token permissions, no long-lived cloud keys (use OIDC federation for short-lived credentials), secrets only for the jobs that need them, and great care with workflows triggered by untrusted pull requests.
- **Provenance and integrity**: the **SLSA** framework defines levels of build integrity; **Sigstore** (cosign) signs artifacts and records signatures in a public transparency log; verify signatures at deploy time.
- **SBOMs** (software bills of materials, in SPDX or CycloneDX format) list what's inside your software, so you can answer "are we affected?" in minutes when the next Log4Shell lands.
- **Ecosystem hygiene**: private registries or proxies, reserved internal package names, and new-dependency review.

:::exercise
id: unpinned-actions
title: Find unpinned GitHub Actions
--- prompt
Write `unpinned(workflow)` that scans GitHub Actions workflow text and returns a list of `(line_number, reference)` for every `uses:` reference that **isn't** pinned to a full 40-character commit SHA. Line numbers start at 1. Ignore local actions (starting with `./`) and Docker references pinned by digest (`docker://...@sha256:...`). References may be quoted.
--- starter
import re

def unpinned(workflow: str) -> list:
    pass
--- solution
import re

def unpinned(workflow: str) -> list:
    out = []
    for n, line in enumerate(workflow.splitlines(), start=1):
        m = re.search(r"uses:\s*['\"]?([^'\"\s#]+)", line)
        if not m:
            continue
        ref = m.group(1)
        if ref.startswith("./"):
            continue
        if ref.startswith("docker://"):
            if "@sha256:" not in ref:
                out.append((n, ref))
            continue
        _, _, version = ref.partition("@")
        if not re.fullmatch(r"[0-9a-f]{40}", version):
            out.append((n, ref))
    return out
--- tests
wf = """name: build
on: [push]
jobs:
  build:
    runs-on: ubuntu-latest
    permissions:
      contents: read
    steps:
      - uses: actions/checkout@08eba0b27e820071cde6df949e0beb9ba4906955
      - uses: actions/setup-node@v4
      - uses: "tj-actions/changed-files@v45"
      - uses: ./.github/actions/lint
      - uses: docker://alpine@sha256:4bcff63911fcb4448bd4fdacec207030997caf25e9bea4045fa6c8c44de311d1
      - uses: docker://alpine:3.20
      - uses: some-org/deploy@main  # deploys to prod
"""
assert unpinned(wf) == [(10, "actions/setup-node@v4"), (11, "tj-actions/changed-files@v45"), (14, "docker://alpine:3.20"), (15, "some-org/deploy@main")], "Tags and branches are mutable; SHAs and digests are not"
assert unpinned("steps:\n  - run: echo hi\n") == [], "No uses lines"
--- hint
For each line, capture what follows `uses:` (optionally quoted). Skip `./` paths, check `docker://` refs for `@sha256:`, and otherwise require the part after `@` to be exactly 40 lowercase hex characters.
:::

:::quiz
Q: Why pin a GitHub Action to a commit SHA rather than a tag like v4?
+ Tags can be moved to point at different (possibly malicious) code; a commit SHA can't change
- SHAs run faster
- Tags aren't supported
- GitHub requires it
E: The tj-actions compromise worked precisely by repointing tags.

Q: What is dependency confusion?
+ Publishing a public package with an internal package's name so build tools download the attacker's version
- Two packages with the same licence
- A dependency with a security bug
- Forgetting to update a dependency
E: Resolvers that prefer public registries or higher versions can be tricked.

Q: How does an SBOM help when a new critical library vulnerability is announced?
+ It lets you quickly find which of your products contain the affected component and version
- It patches the vulnerability automatically
- It blocks exploitation
- It encrypts the software
E: Inventory first: you can't fix what you can't find.
:::

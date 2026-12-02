---
id: risk-management
title: Managing Cyber Risk
summary: Likelihood and impact, heat maps versus money, annualised loss expectancy, and the four ways to treat a risk.
minutes: 17
xp: 90
tags: grc, risk management, ale, fair, risk register
---

Security budgets are finite and threats are not. **Risk management** is how organisations decide which problems deserve money and attention first, and it's the language that connects security teams to boards.

## The vocabulary

- **Asset**: something of value (data, systems, reputation, people's safety).
- **Threat**: something that could cause harm (a ransomware gang, a flood, a careless insider).
- **Vulnerability**: a weakness the threat could use.
- **Risk**: the chance of harm and how bad it would be, roughly **likelihood × impact**.
- **Inherent risk** is before controls; **residual risk** is what's left after them.
- **Risk appetite** is how much risk leadership is willing to accept in pursuit of its goals.

## Qualitative: the heat map

Most organisations rate likelihood and impact on 1–5 scales and plot risks on a grid. It's fast and easy to explain, but the numbers are ordinal (a 4 isn't "twice" a 2), people rate the same risk differently, and multiplying labels can mislead.

## Quantitative: money

Classic formulas from insurance:

- **SLE** (single loss expectancy) = asset value × **exposure factor** (the share lost per incident)
- **ALE** (annualised loss expectancy) = SLE × **ARO** (annual rate of occurrence)

A \$2,000,000 system that loses 40% of its value per ransomware incident, expected once every four years (ARO 0.25), has SLE \$800,000 and ALE \$200,000. A control is worth buying if the ALE it removes exceeds what it costs per year. **FAIR** (Factor Analysis of Information Risk) refines this with ranges and simulations instead of single guesses, since nobody knows the ARO precisely.

:::widget risk-matrix
:::

## Treating risk

| Option | Example |
|---|---|
| **Mitigate** | Add controls: MFA, EDR, immutable backups |
| **Transfer** | Cyber insurance or contracts shift some financial impact (but not the obligations or the reputational damage) |
| **Avoid** | Stop doing the risky thing: retire the legacy app, stop collecting the data |
| **Accept** | Formally decide the residual risk is within appetite, with a named owner and a review date |

Everything goes into a **risk register**: the risk, owner, ratings, treatment, status and review dates. A register nobody updates is decoration; a good one drives the security roadmap.

:::exercise
id: ale-control
title: Is the control worth it?
--- prompt
Write `ale(asset_value, exposure_factor, aro)` returning annualised loss expectancy, and `control_value(ale_before, ale_after, annual_cost)` returning the yearly net benefit of a control (the reduction in ALE minus its cost; negative means it costs more than it saves).
--- starter
def ale(asset_value: float, exposure_factor: float, aro: float) -> float:
    pass

def control_value(ale_before: float, ale_after: float, annual_cost: float) -> float:
    pass
--- solution
def ale(asset_value: float, exposure_factor: float, aro: float) -> float:
    return asset_value * exposure_factor * aro

def control_value(ale_before: float, ale_after: float, annual_cost: float) -> float:
    return (ale_before - ale_after) - annual_cost
--- tests
before = ale(2_000_000, 0.4, 0.25)
assert abs(before - 200_000) < 1e-6, "SLE 800,000 once every four years"
after = ale(2_000_000, 0.1, 0.1)
assert abs(after - 20_000) < 1e-6, "Immutable backups shrink the loss; EDR makes it rarer"
assert abs(control_value(before, after, 60_000) - 120_000) < 1e-6, "Saves 180,000 a year for 60,000"
assert control_value(before, after, 250_000) < 0, "Too expensive to justify on these numbers"
--- hint
ALE = asset value × exposure factor × ARO. The control's value is how much ALE it removes, minus what it costs.
:::

:::quiz
Q: A laptop worth \$3,000 including data is lost about twice a year across a team, and each loss costs its full value. What is the ALE?
= 6000
H: SLE = value × exposure factor; ALE = SLE × ARO.
E: SLE is \$3,000 (exposure factor 1.0) and ARO is 2, so ALE is \$6,000.

Q: Buying cyber insurance is an example of which risk treatment?
+ Transfer
- Avoid
- Accept
- Mitigate
E: Insurance shifts part of the financial impact, though not the legal duties or the reputational damage.

Q: What makes a risk acceptance legitimate?
+ A named owner with authority decides the residual risk is within appetite, and it's reviewed on a date
- The security team ignores the issue
- Nobody has complained yet
- The risk is rated low by the vendor
E: Acceptance is an explicit, owned, time-bound decision.
:::

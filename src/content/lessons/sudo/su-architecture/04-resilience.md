---
id: resilience
title: Cyber Resilience and Recovery
summary: Planning to keep operating through incidents: business impact analysis, RTO and RPO, availability arithmetic, single points of failure, and tested recovery.
minutes: 17
xp: 100
tags: resilience, business continuity, disaster recovery, rto, rpo, availability
---

Prevention fails sometimes. **Cyber resilience** is the ability to anticipate, withstand, recover from and adapt to attacks and failures, so the organisation keeps delivering what matters most, even on its worst day.

## Start with the business

A **business impact analysis (BIA)** asks, for each business process: what does it depend on, and what happens, hour by hour, if it stops? It produces two numbers per system:

- **RTO (recovery time objective)**: how quickly it must be running again.
- **RPO (recovery point objective)**: how much data, measured in time, you can afford to lose. An RPO of 15 minutes needs backups or replication at least every 15 minutes.

These numbers drive the design: a 4-hour RTO might need a warm standby; a 7-day RTO might be fine with restoring from backup.

## Availability arithmetic

Availability is the fraction of time something works.

- Components in **series** (all must work): multiply availabilities. Two 99.9% components in series give 99.8%.
- Components in **parallel** (any one is enough): multiply the *unavailabilities*: 1 − (1 − 0.999)² = 99.9999%.

"Nines" translate into downtime per year: 99.9% is about 8.8 hours; 99.99% about 53 minutes; 99.999% about 5 minutes. Redundancy only helps if the redundant parts don't fail together, so watch for **common-mode failures**: the same software update, the same cloud region, the same admin credentials.

## Concentration risk

In July 2024 a faulty CrowdStrike update crashed millions of Windows machines at once, grounding flights and disrupting hospitals. Nothing was hacked; the lesson was resilience. Organisations that recovered fastest had tested recovery procedures, could reach BitLocker recovery keys without the systems that were down, and knew which systems to restore first.

## Making recovery real

- **Immutable, isolated backups**, and an **isolated recovery environment** to rebuild in when the main network can't be trusted.
- **Recovery order**: identity and core infrastructure first, then the most critical business services.
- **Out-of-band communication** for when email and chat are down or compromised.
- **Test it**: restore tests, disaster recovery exercises and tabletop exercises. Some teams practise **chaos engineering**, deliberately breaking components to prove the system copes.

:::exercise
id: availability
title: Availability of a system design
--- prompt
A design is a nested tuple: `("unit", a)` for a component with availability `a`, `("series", [parts])` where all parts are needed, or `("parallel", [parts])` where any one part is enough. Write `availability(node)` (recursively) and `downtime_minutes(a)`, the expected downtime per 365-day year for availability `a`.
--- starter
def availability(node) -> float:
    pass

def downtime_minutes(a: float) -> float:
    pass
--- solution
def availability(node) -> float:
    kind, value = node
    if kind == "unit":
        return value
    parts = [availability(p) for p in value]
    if kind == "series":
        total = 1.0
        for p in parts:
            total *= p
        return total
    if kind == "parallel":
        down = 1.0
        for p in parts:
            down *= 1 - p
        return 1 - down
    raise ValueError(kind)

def downtime_minutes(a: float) -> float:
    return (1 - a) * 365 * 24 * 60
--- tests
web = ("parallel", [("unit", 0.99), ("unit", 0.99)])
assert abs(availability(web) - 0.9999) < 1e-12, "Two 99% servers in parallel"
db = ("unit", 0.999)
idp = ("unit", 0.9995)
app = ("series", [web, db, idp])
assert abs(availability(app) - 0.9999 * 0.999 * 0.9995) < 1e-12, "Everything in series"
assert abs(downtime_minutes(0.999) - 525.6) < 1e-6, "Three nines is about 8.8 hours a year"
assert availability(app) < 0.999, "The single database and identity provider dominate"
better = ("series", [web, ("parallel", [db, db]), idp])
assert availability(better) > availability(app), "Removing a single point of failure helps"
--- hint
Recurse into the parts. Series multiplies availabilities; parallel is 1 minus the product of unavailabilities. A year has 365 × 24 × 60 minutes.
:::

:::quiz
Q: A payment system can lose at most 5 minutes of transactions. Which objective is that?
+ The recovery point objective (RPO)
- The recovery time objective (RTO)
- Mean time between failures
- Service level agreement
E: RPO is how much data loss, measured in time, is acceptable.

Q: Two components, each 99% available, are both required. What is the combined availability?
+ 98.01%
- 99%
- 99.99%
- 198%
E: Series multiplies: 0.99 × 0.99 = 0.9801.

Q: Why test restores rather than just checking that backup jobs succeeded?
+ Backups can be incomplete, corrupt or impossible to restore in time, and only a restore proves otherwise
- Restore tests are required by GDPR
- Backup jobs never fail
- It makes backups faster
E: A backup you can't restore is not a backup.
:::

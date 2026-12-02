---
id: precision-and-recall
title: Precision, Recall and the Base Rate
summary: Measuring detections with the confusion matrix, why rare attacks make even excellent detectors noisy, and tuning thresholds to what analysts can handle.
minutes: 18
xp: 110
tags: detection, precision, recall, base rate, alert fatigue, statistics
---

Every detection makes two kinds of mistake: it misses real attacks (**false negatives**) and it fires on harmless activity (**false positives**). Measuring both, honestly, is how detection teams decide what to deploy and how to tune it.

## The confusion matrix

| | Really malicious | Really benign |
|---|---|---|
| **Alert fired** | True positive (TP) | False positive (FP) |
| **No alert** | False negative (FN) | True negative (TN) |

- **Precision** = TP / (TP + FP): when it fires, how often is it right?
- **Recall** (detection rate) = TP / (TP + FN): of the real attacks, how many does it catch?
- **False positive rate** = FP / (FP + TN): of the benign events, how many trigger it?
- **F1** = the harmonic mean of precision and recall, a single summary when you need one.

## The base-rate problem

Security data is overwhelmingly benign. Suppose a network produces **1,000,000** events a day, of which **10** are malicious. A detector with **99% recall** and an apparently tiny **0.1% false positive rate** produces:

- about 10 × 0.99 ≈ **9.9** true alerts, and
- about 999,990 × 0.001 ≈ **1,000** false alerts.

Precision is under **1%**: analysts would wade through about a hundred false alarms per real one. That's the **base-rate fallacy**, and it's why "99% accurate" means little in security. Precision depends on the base rate as much as on the detector, which is why alert volume, not just accuracy, decides whether a detection is usable.

:::widget detection-tuning
:::

## Living with it

- Tune thresholds to the team's **alert budget**: how many alerts it can investigate properly per day.
- Raise precision by **combining signals** (a rare process *and* an outbound connection *and* a new admin account) and by **enrichment** (asset criticality, user role, threat intel).
- Route low-precision signals into **risk scores** or hunting queues rather than paging people.
- Measure continuously: precision from analyst verdicts, recall from red-team and emulation tests.

:::exercise
id: base-rate
title: Expected alerts from base rates
--- prompt
Write `expected_alerts(events, malicious, recall, fpr)` that returns a dict with `true_alerts`, `false_alerts` and `precision` (as floats; precision 0.0 if there are no alerts). `events` is the total number of events, `malicious` how many are attacks, `recall` the detection rate on attacks and `fpr` the false positive rate on benign events.
--- starter
def expected_alerts(events: int, malicious: int, recall: float, fpr: float) -> dict:
    pass
--- solution
def expected_alerts(events: int, malicious: int, recall: float, fpr: float) -> dict:
    tp = malicious * recall
    fp = (events - malicious) * fpr
    precision = tp / (tp + fp) if tp + fp > 0 else 0.0
    return {"true_alerts": tp, "false_alerts": fp, "precision": precision}
--- tests
r = expected_alerts(1_000_000, 10, 0.99, 0.001)
assert abs(r["true_alerts"] - 9.9) < 1e-9, "10 attacks, 99% caught"
assert abs(r["false_alerts"] - 999.99) < 1e-6, "0.1% of the 999,990 benign events"
assert abs(r["precision"] - 9.9 / (9.9 + 999.99)) < 1e-12 and r["precision"] < 0.01, "Precision under 1%"
better = expected_alerts(1_000_000, 10, 0.9, 0.00001)
assert 0.46 < better["precision"] < 0.48, "Cutting false positives a hundredfold lifts precision from under 1% to about 47%, even with lower recall"
assert expected_alerts(100, 0, 1.0, 0.0)["precision"] == 0.0, "No alerts at all"
--- hint
True alerts = malicious × recall. False alerts = (events − malicious) × fpr. Precision = true / (true + false).
:::

:::quiz
Q: A detector has 95% recall and a 1% false positive rate. In 100,000 events with 5 attacks, roughly how many false alerts will it raise?
= 1000
H: 1% of the benign events.
E: 99,995 benign events × 0.01 ≈ 1,000 false alerts, against about 4.75 true ones.

Q: Why does precision collapse when attacks are rare?
+ Even a small false positive rate applied to a huge number of benign events outnumbers the few true detections
- Rare attacks are harder to log
- Recall goes up when attacks are rare
- Precision doesn't depend on base rates
E: That's the base-rate fallacy.

Q: Which change usually raises a detection's precision most?
+ Requiring several independent suspicious signals together, plus enrichment
- Lowering the threshold
- Sending alerts to more analysts
- Deleting the runbook
E: Combining signals filters out benign coincidences.
:::

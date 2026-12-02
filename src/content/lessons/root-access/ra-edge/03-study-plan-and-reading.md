---
id: study-plan-and-reading
title: Study Plans and Further Reading
summary: Learning that sticks (spaced repetition, active recall, practice), how this app schedules your reviews, sample 12-week plans by role, and the books and free resources worth your time.
minutes: 16
xp: 80
tags: careers, learning, spaced repetition, study plan, books
---

Security is too large to learn by reading alone, and it changes too fast to learn once. The habits that work are well established by learning research: **retrieve, space, practise, and apply**.

## How to learn so it sticks

- **Active recall**: test yourself instead of rereading. Quizzes, flashcards and explaining aloud beat highlighting.
- **Spaced repetition**: review just before you'd forget, at growing intervals.
- **Interleaving**: mix topics in practice sessions (ports, then crypto, then logs) rather than drilling one for hours.
- **Deliberate practice**: labs and exercises at the edge of your ability, with feedback.
- **Apply it**: build something, investigate something, write it up.

## How this app schedules flashcards

The flashcards use **Leitner boxes**. A new card starts outside the boxes (box 0). When you grade it:

- **Again**: back to box 1, due again today.
- **Hard**: stays in its box (at least box 1), due after half its usual interval (at least one day).
- **Good**: moves up one box; **Easy**: up two (at most box 6).
- Boxes 1 to 6 come due after **1, 3, 7, 14, 30 and 60 days**.

:::exercise
id: leitner
title: The app's review scheduler
--- prompt
Write `review(box, grade)` returning `(new_box, days_until_due)` using the rules above, with `INTERVALS = [1, 3, 7, 14, 30, 60]` for boxes 1–6. `box` is 0–6 and `grade` is `"again"`, `"hard"`, `"good"` or `"easy"`. For "hard", the interval is half the box's interval, rounded down, but at least 1.
--- starter
INTERVALS = [1, 3, 7, 14, 30, 60]

def review(box: int, grade: str) -> tuple:
    pass
--- solution
INTERVALS = [1, 3, 7, 14, 30, 60]

def review(box: int, grade: str) -> tuple:
    if grade == "again":
        return 1, 0
    if grade == "hard":
        box = max(1, box)
        return box, max(1, INTERVALS[box - 1] // 2)
    box = min(6, box + (1 if grade == "good" else 2))
    return box, INTERVALS[box - 1]
--- tests
assert review(0, "good") == (1, 1), "A new card graded good"
assert review(0, "easy") == (2, 3)
assert review(0, "hard") == (1, 1), "Hard on a new card: box 1, at least a day"
assert review(4, "again") == (1, 0), "Forgotten: back to box 1, due today"
assert review(4, "hard") == (4, 7), "Half of 14 days"
assert review(5, "easy") == (6, 60) and review(6, "good") == (6, 60), "Capped at box 6"
--- hint
Handle "again" and "hard" first. For "good" and "easy", move up one or two boxes, cap at 6, and look up `INTERVALS[box - 1]`.
:::

## Sample 12-week plans

| Weeks | SOC analyst | Security engineer | AppSec |
|---|---|---|---|
| 1–3 | Guest Access: networking, Linux, Windows, logs | Guest Access: Linux, Python, networking | Guest Access: web basics, Python, crypto |
| 4–6 | User Space: SOC, phishing, IR | User Space: identity, network defence | User Space: web, identity |
| 7–9 | Triage drills, log hunting, Sigma | Sudo: cloud, automation, detection as code | Sudo: AppSec, supply chain |
| 10–12 | Home-lab detections and a write-up; mock interviews | Build and publish a tool; mock interviews | Code review drills, a threat model write-up; mock interviews |

Keep flashcards going throughout, about 15 minutes a day.

## Books worth reading

- *Security Engineering* by Ross Anderson (3rd edition, 2020): the broadest single book on how systems fail.
- *Threat Modeling: Designing for Security* by Adam Shostack (2014).
- *Serious Cryptography* by Jean-Philippe Aumasson (2nd edition, 2024) and *Real-World Cryptography* by David Wong (2021).
- *The Practice of Network Security Monitoring* by Richard Bejtlich (2013).
- *Practical Malware Analysis* by Michael Sikorski and Andrew Honig (2012): old, still the standard introduction.
- *Hacking: The Art of Exploitation* by Jon Erickson (2nd edition, 2008), for memory corruption fundamentals.
- *Black Hat Python* by Justin Seitz and Tim Arnold (2nd edition, 2021).

## Free resources to follow

- **References**: MITRE ATT&CK, the OWASP Cheat Sheet Series, NIST publications, CISA advisories and the KEV catalog.
- **Practice**: PortSwigger Web Security Academy, picoCTF, OverTheWire.
- **News and research**: Google Project Zero's blog, the tl;dr sec newsletter, conference talk recordings (BSides, DEF CON, Black Hat, USENIX Security).
- **This app's Job Market Radar**, refreshed each release, to keep your plan aligned with what employers need.

:::quiz
Q: Which study method best improves long-term retention?
+ Spaced active recall: testing yourself at increasing intervals
- Rereading notes many times in one evening
- Highlighting textbooks
- Watching videos at double speed
E: Retrieval practice and spacing are among the best-supported findings in learning research.

Q: In this app, you grade a card in box 3 as Good. When is it next due?
= 14
H: Good moves it up one box. Box 4's interval is…
E: It moves to box 4, which comes due after 14 days.

Q: Why mix topics in a practice session (interleaving)?
+ Switching forces you to choose the right approach each time, which builds more flexible understanding
- It's faster
- It avoids boredom only
- Topics shouldn't be studied separately ever
E: Interleaving feels harder but transfers better to real problems, and to interviews.
:::

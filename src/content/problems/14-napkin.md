---
topic: napkin
---

:::problem
id: nap-bcrypt-days
title: Cracking with bcrypt
difficulty: 2
tags: passwords, keyspace
answer: 241.7
tolerance: 2%
--- prompt
An 8-character password uses only lower-case letters. An attacker can test 10,000 bcrypt guesses per second. How many **days** to try every possibility? (One decimal place.)
--- solution
$26^8 \approx 2.088 \times 10^{11}$ candidates. At $10^4$ per second that's $2.088 \times 10^{7}$ seconds $\approx$ **241.7 days**. With a fast hash at $10^{10}$ per second it would take about 21 seconds, which is why slow hashes matter.
:::

:::problem
id: nap-md5-seconds
title: Cracking with MD5
difficulty: 1
tags: passwords, keyspace
answer: 20.9
tolerance: 3%
--- prompt
The same 8-character lower-case keyspace ($26^8$), but stored as unsalted MD5 and attacked at $10^{10}$ guesses per second. How many seconds to exhaust it?
--- solution
$2.088 \times 10^{11} / 10^{10} \approx$ **20.9 seconds**.
:::

:::problem
id: nap-log-volume
title: Daily log volume
difficulty: 1
tags: logging, capacity
answer: 10
--- prompt
5,000 endpoints each send 2,000 events a day, averaging 1 KB per event. Roughly how many GB per day reach the SIEM? (Use 1 GB = 1,000,000 KB.)
--- solution
$5{,}000 \times 2{,}000 \times 1\text{ KB} = 10^7$ KB = **10 GB** a day.
:::

:::problem
id: nap-retention
title: Retention storage
difficulty: 1
tags: logging, capacity
answer: 900
--- prompt
At 10 GB per day, how many GB do you need to keep 90 days of logs (before compression)?
--- solution
$10 \times 90 = $ **900 GB**. Compression often cuts this several-fold, and hot versus cold tiers change the cost.
:::

:::problem
id: nap-false-alerts
title: False alerts per day
difficulty: 2
tags: detection, base rate
answer: 1000
tolerance: 1%
--- prompt
A rule evaluates 1,000,000 benign events a day with a false-positive rate of 0.1%. How many false alerts per day?
--- solution
$10^6 \times 0.001 = $ **1,000**.
:::

:::problem
id: nap-exfil-rate
title: Exfiltration bandwidth
difficulty: 2
tags: exfiltration, network
answer: 1067
tolerance: 2%
--- prompt
Attackers uploaded 120 GB in 15 minutes. What average bandwidth is that, in megabits per second? (1 GB = $10^9$ bytes.)
--- solution
$120 \times 10^9 \times 8$ bits / 900 s $\approx 1.067 \times 10^9$ bit/s $\approx$ **1,067 Mbps**. Spikes like this should trip egress monitoring.
:::

:::problem
id: nap-pin-guess
title: Guessing a PIN
difficulty: 1
tags: probability
answer: 0.03
tolerance: 0.001
--- prompt
A phone locks after 3 wrong attempts at a random 4-digit PIN. What is the attacker's chance of success, in percent?
--- solution
$3 / 10{,}000 = 0.0003 = $ **0.03%**.
:::

:::problem
id: nap-totp
title: Guessing TOTP codes
difficulty: 2
tags: mfa, probability
answer: 0.036
tolerance: 0.001
--- prompt
An attacker gets 3 guesses at a 6-digit TOTP code in each 30-second window, for one hour. Approximately what is their chance of success, in percent?
--- solution
One hour has 120 windows, so 360 guesses, each with chance $10^{-6}$: about $360 \times 10^{-6} = 0.036\%$. Rate limiting keeps it there.
:::

:::problem
id: nap-beacons
title: Beacons per day
difficulty: 1
tags: c2
answer: 1440
--- prompt
An implant beacons every 60 seconds. How many connections does it make per day?
--- solution
$24 \times 60 = $ **1,440**: a steady pattern beacon analysis can spot.
:::

:::problem
id: nap-downtime
title: Downtime budget
difficulty: 2
tags: availability
answer: 262.8
tolerance: 1%
--- prompt
A service promises 99.95% availability. How many minutes of downtime does that allow per 365-day year?
--- solution
$0.0005 \times 525{,}600 = $ **262.8 minutes**, about 4.4 hours.
:::

:::problem
id: nap-analysts
title: Staffing the queue
difficulty: 2
tags: soc
answer: 25
--- prompt
1,200 alerts a day at 10 minutes each. How many 8-hour analyst shifts per day does triage need?
--- solution
200 hours a day ÷ 8 = **25** shifts. Halving noise halves this.
:::

:::problem
id: nap-ale-roi
title: Worth buying?
difficulty: 2
tags: risk
answer: 120000
--- prompt
Ransomware ALE is \$200,000. EDR plus immutable backups cut it to \$20,000 and cost \$60,000 a year. What's the net annual benefit, in dollars?
--- solution
$\$200{,}000 - \$20{,}000 - \$60{,}000 = $ **\$120,000**.
:::

# Wrong Clock Test

How wrong can one server's clock be before the attack story comes out wrong? We compare trusting the
timestamps with letting ARIXA measure the clock from the logs first.

![Results: the old way is right at 20 of 34 clock errors; ARIXA with clock evidence at 34 of 34](chart.png)

## The idea in plain words

Every log line has a time, and that time comes from the server's own clock. If the database
server's clock runs 2 minutes behind, every line it writes is 2 minutes too early.

An attack is a chain of steps: break into the web server, then jump to the database server. We
know the jump came second because its time is later. A wrong clock can make the jump appear
*before* the break-in. The story then makes no sense, and ARIXA's lateral-movement rule (R6) stays
silent, because nothing seems to happen after the break-in.

Servers often leave clues about their own clock in the logs:

- **The server fixed its own clock and wrote it down.** The time service logs a line such as
  `chronyd: System clock wrong by 120 seconds`. That line tells us exactly how far off the clock was.
- **Another log kept a copy of the same lines.** A central log server with a correct clock receives
  copies of the database server's lines. The same line appears in both logs, two minutes apart, so the
  database server's clock is two minutes off.

ARIXA's clock check (`src/src/clockcheck.py`) reads both kinds of clue. It suggests the correction,
and the analyst applies it. It never uses "step B must come after step A" to guess the clock,
because the order of the steps is exactly what we are trying to find out.

## What the test does

1. Take scenario 3 (web01 in London, db01 in New York). True story: web shell on web01, then
   `dbadmin` logs in to db01 from inside the network **55 seconds** later.
2. Pick a clock error for db01, from 1 hour fast to 1 hour slow (34 values). Rewrite db01's log the
   way a clock that wrong would have written it.
3. Run the real ARIXA engine three times for each error: with the clock-fix line, with a central log
   copy instead, and with no clue at all.
4. Score each result. It is **right** only if the login lands after the web shell, rule R6 names
   `dbadmin`, and R6 blames nobody else.

There are 102 engine runs, which take about 10 seconds. Everything runs in a temporary folder, so the
real case is never touched, and no AI is used.

## Results

| How the case was read | Right at | Notes |
|---|---|---|
| Old way: trust the timestamps | **20 / 34** | Right only from 14 min 35 s fast to 55 s slow |
| ARIXA, server logged a clock fix | **34 / 34** | Measured the error exactly every time |
| ARIXA, central log kept copies | **34 / 34** | Measured the error exactly every time (3 shared lines, "medium" confidence) |
| ARIXA, no clock evidence | 20 / 34 | Same as the old way: with no clue there is nothing to fix |

How the old way fails:

- **db01 slow by more than 55 s:** the login appears before the break-in, so R6 is silent and the
  jump to the database is missed. A slow clock only has to beat the attacker's speed. Attackers can
  be fast: CrowdStrike's 2026 Global Threat Report gives a fastest breakout of 27 seconds.
- **db01 fast by 14 min 40 s or more:** the login appears too long after the break-in (more than
  R6's 15-minute window), so R6 is silent again. At 30 minutes fast, R6 blames the innocent
  `backupsvc` account instead of `dbadmin`.

Clock errors this size are real. Buchholz and Tjaden (DFRWS 2007) found more than a quarter of over
8,000 web servers off by more than 10 seconds.

## Honest limits

- **No clue, no fix.** With no clock-fix line and no shared copies, ARIXA is exactly as wrong as the
  old way. The next step is a warning such as "this order is not proven" whenever two steps are closer
  together than the clock uncertainty of their servers.
- **A shared copy shows that two clocks disagree, not which one is wrong.** ARIXA assumes the bigger
  log (usually the central server) is right and corrects the smaller one. The analyst sees this in the
  finding and decides.
- **Errors under 2 seconds are left alone** as normal clock noise (see `+2s` and `-2s` in the
  chart: the story was still right).
- **One scenario with a known answer.** The test is synthetic and covers one attack chain, so the
  "20 / 34" depends on the 55-second gap and the 15-minute window. The rule behind it is general:
  trusting timestamps breaks once a clock error is bigger than the gap between two attack steps.

## Prior work

Estimating clock error from log evidence goes back to Schatz et al. (DFRWS 2006), Willassen (2008)
and Vanini et al. (DFRWS 2024). Plaso and Timesketch document no automatic per-source clock check,
so the claim is "a working tool that does it automatically", not "a new discovery".

## Re-run it

From the repo root:

```
src/.venv/Scripts/python.exe research/wrong_clock_test/wrong_clock_test.py
python research/wrong_clock_test/make_chart.py
```

The first command writes `results.json` and `results.csv`. The second draws `chart.svg`, plus
`chart.png` if Playwright with Edge is installed.

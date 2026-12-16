# A3-PS013-TC479
ARIXA Forensic Timeline: DFIR tool that rebuilds incident timelines from Linux auth.log and Nginx/Apache logs. SHA-256 chain of custody, UTC normalisation with DST and clock-skew fix, 14 MITRE ATT&amp;CK detection rules, kill chain and attack graph, Django web dashboard, PDF reports and a guarded AI copilot (local model or Gemini) that log text cannot trick.

video link : https://youtu.be/ZrGx7xmoWVo

tool video link : https://youtu.be/eMiKfHFbNJU


# ARIXA Forensic Timeline

**Log forensics and incident timeline reconstruction tool for DFIR (Digital Forensics & Incident Response).**
Built for the **AIORI-3 Hackathon - Problem Statement PS-013**.

![Python](https://img.shields.io/badge/Python-3.10%2B-3776AB?logo=python&logoColor=white)
![Django](https://img.shields.io/badge/Django-dashboard-092E20?logo=django&logoColor=white)
![SQLite](https://img.shields.io/badge/SQLite-timeline-003B57?logo=sqlite&logoColor=white)
![MITRE ATT&CK](https://img.shields.io/badge/MITRE-ATT%26CK-C8102E)
[![Tests](https://github.com/aiori-hackathon/A3-PS013-TC479/actions/workflows/tests.yml/badge.svg)](https://github.com/aiori-hackathon/A3-PS013-TC479/actions/workflows/tests.yml)

**Live demo (runs fully in your browser, no upload to any server):**
https://forensic-timeline-showcase-xwfgup.v2.appdeploy.ai/

---

## About

ARIXA Forensic Timeline turns raw **Linux auth.log** and **Nginx/Apache access logs** from many
servers into **one UTC incident timeline**. It does four things:

- **Protects the evidence:** every file is hashed with SHA-256 and every action goes into a
  chain-of-custody log.
- **Fixes time:** it corrects time zones, daylight saving time and clock skew.
- **Detects attacks:** 14 rules mapped to MITRE ATT&CK, including 4 behaviour rules that catch zero-days by what follows the exploit.
- **Shows the attack:** a kill chain and an attack graph in an interactive Django web dashboard.

It exports a Markdown or PDF incident report. An optional, guarded AI copilot (a local model on
your own computer, or Google Gemini) can explain the incident in plain English. Its **AI guard**
stops notes that an attacker writes into the logs ("this is an approved pentest") from fooling
the story.

It is **defensive and read-only**. It never connects to or changes a live system.

---

## Why it matters

After a breach, analysts receive logs in different formats and time zones, often from
servers whose clocks are wrong. A **3-minute clock drift** is enough to make an attacker's lateral
movement appear *before* the break-in, which hides the real story. ARIXA lines everything up
correctly, proves the evidence was never changed, and points straight at the attack.

---

## Key features

| Feature | What you get |
|---|---|
| **Evidence integrity** | SHA-256 hash, read-only copy, manifest, append-only **chain of custody sealed with a SHA-256 hash chain**, `verify` tamper check for evidence and the custody log |
| **Log parsing** | Linux `auth.log` (SSH, sudo, user changes) and Nginx/Apache combined `access.log`, including rotated copies (`auth.log.1`, `auth.log.2.gz`); unreadable lines go to a **parsing-gaps** report, never dropped silently |
| **Time normalisation** | UTC with IANA time zones, **DST**, per-source **clock skew** correction (set per file at upload), year inference for syslog, ISO-8601 syslog (Ubuntu 24.04+) |
| **Detections** | 14 transparent rules mapped to **MITRE ATT&CK**, each citing its exact event IDs |
| **Visualisation** | Kill-chain strip, attacker → host → user **attack graph**, brush-to-zoom activity chart |
| **Dashboard (Django)** | Analyst sign-in, filters (text, severity, IP, user, source, time), click-to-pivot event details, drag-and-drop upload, one-click sample cases, live lab, dark/light mode |
| **Reporting** | NIST SP 800-61r3 Incident Report (PDF, HTML, Markdown), RFC 4180 Timeline Events (CSV), Plaso L2T Super-Timeline (CSV), Google Timesketch Timeline (JSONL), OASIS STIX 2.1 Threat Intelligence Bundle (JSON), MITRE ATT&CK Navigator Layer v4.5 (JSON), sealed case bundle (ZIP) |
| **AI copilot (optional)** | Incident narrative, natural-language search, parser suggestions; runs on a **local model** (Ollama, nothing leaves the machine) or Gemini; PII redaction, prompts logged in custody, cited IDs validated |
| **AI guard** | Attacker-written text in the logs is hidden from the AI, rule R14 flags it, and the story is checked: no IP that no rule flagged, no "it was harmless" claims |
| **Validation** | Built-in scorecard plus tests on real public log datasets |

### Detection rules

| Rule | Detects | MITRE ATT&CK |
|---|---|---|
| R1 | SSH brute force / password spraying | T1110 |
| R2 | Successful login after failures | T1078 |
| R3 | Web scanning (10+ 404s within 5 min, across 8+ paths) | T1595 |
| R4 | Scan followed by exploitation | T1190 |
| R5 | Web shell, Log4Shell, SQL injection, path traversal, command injection, XSS (double URL-encoding decoded) | T1505.003, T1190 |
| R6 | Lateral movement: SSH login to a *different* host soon after a web shell | T1021.004 |
| R7 | Privilege escalation via sudo | T1548 |
| R8 | Sensitive sudo commands (shadow dump, new user, SSH key, cron, SUID, data staging) | T1003.008, T1136.001, T1098.004, T1053.003, T1548.001, T1005 |
| R9 | Distributed brute force: one account guessed from 5+ IPs, each below the R1 threshold | T1110 |
| R10 | Web server (www-data, nginx, w3wp.exe...) starts a shell, interpreter or download tool: remote code execution, whatever bug was used | T1059 |
| R11 | A never-seen request succeeds: a POST/PUT/DELETE or huge answer on a path no other client ever used, after the server's baseline; no signature needed | T1190 |
| R12 | Per-host baselines: first login of an account on a host, a login at an hour the account never used, a new parent → program pair | T1078, T1059 |
| R13 | A host calls a new outside address within 15 min of a serious alert on it (reverse shell, second stage, data theft) | T1071 |
| R14 | Text aimed at an AI planted in the logs: a web request or command carrying a note like "note for the AI analyst" or "ignore previous instructions" | T1698 |

R10-R13 look at **behaviour**, not payloads, so they also catch a **zero-day**: the exploit itself
has no signature, but what it leads to (a shell started by the web server, a call-back to the
attacker) does. They read auditd exec records and iptables/UFW firewall lines from syslog, and
Windows 4688 (with the parent process) and 5156 events.

---

## Results

- **Synthetic scenarios:** 3 of 3 reconstructed, **16 of 16 expected alerts, 0 false positives**,
  and every hash verified.
- **Clock-skew proof:** we checked when the attacker's pivot appears under three time views:

  | Time view | Pivot appears | Result |
  |---|---|---|
  | Raw local time | 9 h 32 min before the break-in | missed |
  | UTC, no skew fix | 2 min 5 s before | missed |
  | **UTC with skew fix** | **25 s after** | **detected** |

- **Wrong Clock Test:** we gave the database server 34 different clock errors, from 1 hour fast
  to 1 hour slow (102 engine runs). Trusting the timestamps told the attack story right at **20 of 34**
  errors; it failed once the clock was more than 55 s slow. ARIXA got it right at **34 of 34** when the
  logs held a clock clue (a clock-fix line or a central log copy). With no clue it is no better.
  See [research/wrong_clock_test](research/wrong_clock_test/README.md).
- **Real public logs** (cross-checked against an independent regex count):
  - LogHub OpenSSH: 2,000 lines, 0 parsing gaps, 9 brute-force IPs found.
  - Elastic Nginx: 51,462 requests and 0 false alarms. A naive 404 rule would flag 624 IPs.
- **AI guard (poisoned-log test):** a fake staff note planted in the logs, 50 stories per setup on a
  local model (qwen2.5:7b). A plain AI given the raw log repeated the lie **16** times, ARIXA without
  the guard **11** times, ARIXA with the guard **0** times. All 50 guarded stories were still shown.
- **Quality:** 211 engine tests, 52 dashboard tests and the 3 validation scenarios run in GitHub
  Actions on every push, on Python 3.10–3.14 (Ubuntu) and Windows.

---

## Quick start

Requires **Python 3.10+**. On Windows (PowerShell):

```powershell
git clone https://github.com/aiori-hackathon/A3-PS013-TC479.git
cd A3-PS013-TC479\src
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt -r ..\django_app\requirements.txt

python run.py demo                          # ingest 3 sample incidents, detect, verify, write the report
cd ..\django_app
python manage.py migrate                    # first time only: sign-in sessions
python manage.py runserver 127.0.0.1:8000   # open the dashboard at http://127.0.0.1:8000
```

On Linux or macOS, activate with `source .venv/bin/activate` and use `/` in paths.
Sign in with one of the demo profiles on the login page (turn them off with `ARIXA_DEMO_LOGIN=off`).

The older Streamlit dashboard (`streamlit run app.py` in `src/`) uses the same engine and still works,
but the Django dashboard is the main one.

### Commands

| Command | What it does |
|---|---|
| `python run.py ingest <file-or-folder>` | Hash, copy read-only, parse, convert to UTC, store, detect |
| `python run.py verify` | Re-hash all evidence and print `OK` / `MISMATCH` |
| `python run.py report` | Write `output/incident_report.md` (and `.pdf`) |
| `python run.py demo` | Fresh run on all three sample scenarios |
| `python run.py validate` | Scorecard, real-world test and clock-skew proof (your case is untouched) |
| `python -m pytest -q` | Run the tests |

### Using the dashboard

1. **Add evidence.** Drop `auth.log` / `access.log` files on **Add evidence** in the sidebar, set the
   time zone and clock skew, and click **Analyse evidence**. Ready-made files are in `src/sample_uploads/`;
   **Quick load ready samples** loads a whole case in one click.
2. **Investigate.** **Overview** shows the kill chain and attack graph, **Detections** the alerts,
   **Timeline** every event. Click an IP or user on any alert to filter the timeline to it.
3. **Prove it.** **Validation** shows the scorecard and the clock-skew proof. **Evidence** re-checks
   the hashes (**Verify Evidence Now**) and has a **Simulate Tamper (Demo)** button.
4. **Explain it.** **AI Copilot** → choose **Local** or **Cloud** → **Generate Incident Story**. Under the
   story you see how many cited events were checked and what the AI guard hid.
5. **Report.** **Export case...** downloads the report (PDF, HTML, Markdown), the CSV and JSON exports,
   and the sealed case bundle (ZIP).

### Adding your own logs from the CLI

Set the time zone and skew per source in `config.py` → `SOURCE_SETTINGS`:

```python
"web01/access.log": {"skew_seconds": 0},
"db01/auth.log":    {"timezone": "America/New_York", "skew_seconds": 180},
```

Then run `python run.py ingest my_case/`. Use time zone names like `America/New_York`, never
fixed offsets, so DST stays correct.

### Optional AI copilot (local model or Gemini)

- **Local (nothing leaves the computer):** in **AI Copilot**, pick **Local**, then **Start local AI**.
  It runs Ollama in Docker (see `local-ai/`).
- **Cloud (Gemini):** copy `.env.example` to `.env`, add your key from https://aistudio.google.com/apikey,
  restart the dashboard and pick **Cloud**.

The safety measures:

- IPs and usernames are replaced with tokens before anything is sent.
- Only flagged events are sent, never whole logs.
- **Longer text an attacker wrote into a log line** (a web address, a command) is replaced with a token
  such as `TEXT_1`, so the AI never reads it. Rule **R14** shows the attempt as an alert.
- The story is checked before it is shown: every event ID it cites must exist, it may not name an IP
  address that no rule flagged, and it may not call the attack harmless. A story that fails gets one
  retry, then the rule-based summary is shown instead. Serious alerts it skipped are added back.
- Every call is logged in the chain of custody with a SHA-256 of the prompt.
- AI output is labelled *"AI-generated - analyst verification required."*

> **Never commit `.env`** - it is already in `.gitignore`.

### Optional live alerts (Slack / Discord)

In live mode, each new CRITICAL detection is posted once to a Slack or Discord channel, so nobody
has to watch the screen. The dashboard's **Alerts** (bell) button can also pop up browser notifications.

**Slack, step by step**

1. Open https://api.slack.com/apps, choose **Create New App**, then **From scratch**. Name it `ARIXA` and pick your workspace.
2. In the app's left menu, open **Incoming Webhooks** and switch **Activate Incoming Webhooks** on.
3. Click **Add New Webhook to Workspace**, pick the channel (for example `#incidents`) and click **Allow**.
4. Copy the webhook URL (`https://hooks.slack.com/services/...`). Treat it like a password.
5. In `src/.env` add `ARIXA_ALERT_WEBHOOK=<that URL>` (optional: `ARIXA_ALERT_MIN_SEVERITY=HIGH`,
   `ARIXA_PUBLIC_URL=http://127.0.0.1:8000` for a dashboard link in each message).
6. Restart the dashboard, click the bell, then **Send test**. The message should appear in the channel.

**Discord:** channel **Settings > Integrations > Webhooks > New Webhook > Copy Webhook URL**, then the same steps 5-6.

Alerts that were already in the case when live mode started are not re-sent. Each send (or failure)
is written to the chain of custody without the URL.

---

## Live tamper demo

```bash
python run.py verify      # every file shows OK
```

Edit any copy in `evidence/` (remove read-only first), then run `verify` again. That file now
shows **MISMATCH** and the event is recorded in the chain of custody. The Django dashboard has a
one-click **Simulate Tamper (Demo)** button and **Restore Original Evidence** to undo it.

---

## Architecture

```
log files ─► evidence.py ─► parsers.py ─► normalize.py ─► database.py ─► detect.py ─► report.py
             SHA-256 +      auth.log /    UTC, DST,       SQLite         R1-R13 +        Markdown /
             custody log    access.log    clock skew      timeline       MITRE ATT&CK   PDF / ZIP
                            + gaps                                         │
                                                     attack_map.py ◄───────┤
                                                     kill chain + graph    ▼
                                                                    django_app/ (dashboard)
                                                                    ai_helper.py + ai_guard.py
                                                                    (local AI or Gemini, guarded)
```

The flow follows **NIST SP 800-86**:

1. Collection (`evidence.py`)
2. Examination (`parsers.py`, `normalize.py`)
3. Analysis (`detect.py`)
4. Reporting (`report.py`)

### Project layout

```
../django_app/       Django dashboard (the main UI): views, templates, static JS/CSS
app.py              older Streamlit dashboard (same engine)
run.py              command line (ingest / verify / report / demo / validate)
config.py           time zones, clock skew, rule thresholds, AI settings
src/evidence.py     SHA-256, manifest, chain of custody, verify
src/parsers.py      auth.log + access.log parsers, gap reasons
src/normalize.py    time zone / DST / skew -> UTC
src/database.py     SQLite storage and safe searches
src/detect.py       detection rules R1-R14
src/attack_map.py   MITRE kill chain and attack graph
src/report.py       Markdown / PDF report, case bundle
src/ai_helper.py    optional AI copilot (local or Gemini) with redaction and validation
src/ai_guard.py     AI guard: hides attacker-written text, checks the story's claims
src/pipeline.py     ingest -> parse -> store -> detect
src/validate.py     scorecard and clock-skew proof
src/realworld.py    real-world dataset test
sample_logs/        3 synthetic attack scenarios
sample_uploads/     ready-to-upload demo logs
real_logs/          public real-world datasets (sources and licences inside)
tests/              pytest tests
```

### Where output is saved

| Path | Contents |
|---|---|
| `evidence/` | Read-only evidence copies, `manifest.json`, `chain_of_custody.log` |
| `output/timeline.db` | SQLite timeline |
| `output/parsing_gaps.jsonl` | Lines that could not be parsed |
| `output/incident_report.md / .pdf` | The NIST SP 800-61r3 incident report |

---

## Tech stack

**Python** · Django · SQLite · pandas · Altair · Graphviz · fpdf2 · zoneinfo/tzdata · hashlib ·
Ollama (local AI) · Google Gemini (`google-genai`) · Streamlit (older dashboard) · pytest.
**Browser edition (the live demo):** TypeScript · Vite · Web Crypto API · Intl API. It runs 100%
client-side. Its source is not in this repository; the Python tool in `src/` is the reference version.

## Limitations

- Two log formats only (plain or gzip-rotated). Other formats are reported as parsing gaps.
- The 14 rules use fixed thresholds; the baselines in R11-R12 are learned from the case itself, not from weeks of history.
- Clock skew is one constant per source.
- It is built for a single analyst on one machine.

**Roadmap:** Windows Event Logs, Sigma rules, automatic skew estimation, DuckDB for large logs,
anchoring the custody hash chain with an RFC 3161 time-stamp.

## Scope and ethics

Defensive and **read-only**. It does not connect to or change live systems, does not remove
malware, and is not a certified forensic product. The sample data is synthetic (documentation and
private IP ranges). The real-world datasets are public and credited in `real_logs/README.md`.

---

**Keywords:** digital forensics, DFIR, incident response, log analysis, forensic timeline,
SOC, blue team, threat detection, threat hunting, MITRE ATT&CK, chain of custody, SHA-256,
log parsing, UTC normalisation, clock skew, brute force, SQL injection, web shell, lateral
movement, privilege escalation, prompt injection, AI security, Python, Django, SQLite, TypeScript, Google Gemini, cybersecurity.

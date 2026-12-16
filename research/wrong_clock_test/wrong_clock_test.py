"""
Wrong Clock Test: how big a server clock error breaks the attack story, trusting the timestamps
versus letting ARIXA measure the clock from the logs first.

Scenario 3 (web01 in London, db01 in New York). The true story: the attacker runs commands
through a web shell on web01, then logs in to db01 as dbadmin 55 s later (rule R6, lateral
movement). We give db01 a clock that is `e` seconds SLOW (negative = FAST), rewrite its log the
way that clock would have written it, and run the REAL ARIXA engine on each copy.

Each clock error is run three times, with different evidence about db01's clock in the logs:

  sync   : db01's own log has a clock-sync line (chronyd "System clock wrong by e seconds")
  shared : no sync line, but a central log server (correct clock) kept copies of db01's routine
           lines; it was down 04:20-04:50 db01 time, so it has none of the attack lines
  none   : no evidence about the clock at all

and four ways of reading the case are scored:

  old            : trust the timestamps (time zones right, no clock fix), what timeline tools do
  arixa_sync     : ARIXA's clock check on the "sync" run, its suggestion applied
  arixa_shared   : ARIXA's clock check on the "shared" run, its suggestion applied
  arixa_none     : ARIXA on the "none" run (nothing to apply)

The story counts as RIGHT when db01's dbadmin login lands after the web shell AND R6 names dbadmin
AND R6 accuses no innocent account. Only db01's own copy of each line is scored, so the central
copy cannot "give away" the answer.

Everything runs in a throwaway folder; the real case is never touched. No AI is used.
Usage (from the repo root):
  src/.venv/Scripts/python.exe research/wrong_clock_test/wrong_clock_test.py
Writes results.json and results.csv next to this file.
"""
import csv
import json
import re
import shutil
import sys
import tempfile
import time
from datetime import datetime, timedelta
from pathlib import Path

HERE = Path(__file__).resolve().parent
SRC = HERE.parent.parent / "src"
sys.path.insert(0, str(SRC))

import config  # noqa: E402
from src import validate  # noqa: E402

SCEN = SRC / "sample_logs" / "scenario3_multi_timezone"
SAMPLE_SKEW = 180        # the sample db01 log was written by a clock 180 s slow
PIVOT_GAP = 55           # true seconds from the first web-shell command to the dbadmin login
SYSLOG = re.compile(r"^(?P<mon>[A-Z][a-z]{2}) (?P<day>[ \d]\d) (?P<t>\d\d:\d\d:\d\d)")
ISO = re.compile(r"(?P<iso>\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d)(?P<off>[+-]\d\d:\d\d)")
CHRONY = re.compile(r"System clock wrong by [+-]?\d+(?:\.\d+)? seconds")
NEW_YORK = timedelta(hours=-4)                     # EDT on 9 Oct 2026
CENTRAL_DOWN = ("04:20:00", "04:50:00")            # db01 true local time the log server was down

ERRORS = [-3600, -1800, -900, -880, -875, -870, -600, -300, -120, -60, -30, -10, -5, -2, 0,
          2, 5, 10, 20, 30, 45, 50, 54, 55, 56, 60, 90, 120, 180, 300, 600, 900, 1800, 3600]
CONDITIONS = ("old", "arixa_sync", "arixa_shared", "arixa_none")


def true_lines():
    """db01's lines with TRUE local times: (true local datetime or None, line text)."""
    fix = timedelta(seconds=SAMPLE_SKEW)
    out = []
    for line in (SCEN / "db01_auth.log").read_text(encoding="utf-8").splitlines():
        m = SYSLOG.match(line)
        if m:
            t = datetime.strptime(f"2026 {m['mon']} {m['day'].strip()} {m['t']}", "%Y %b %d %H:%M:%S") + fix
            out.append((t, line[m.end():]))
            continue
        m = ISO.search(line)
        t = datetime.strptime(m["iso"], "%Y-%m-%dT%H:%M:%S") + fix if m else None
        out.append((t, line))
    return out


def db01_log(e: int, sync_line: bool) -> str:
    """db01's log as a clock `e` s slow would have written it (written time = true time - e)."""
    out = []
    for t, rest in true_lines():
        if "chronyd" in rest:
            if not sync_line or abs(e) < 1:
                continue                         # chrony logs nothing for a right clock
            rest = CHRONY.sub(f"System clock wrong by {e:.6f} seconds", rest)
        if t is None:
            out.append(rest)
            continue
        w = t - timedelta(seconds=e)
        if rest.startswith("<"):                 # RFC 5424 line: rewrite its ISO time in place
            m = ISO.search(rest)
            out.append(rest[:m.start()] + w.strftime("%Y-%m-%dT%H:%M:%S") + m["off"] + rest[m.end():])
        else:
            out.append(f"{w.strftime('%b')} {w.day:>2} {w.strftime('%H:%M:%S')}" + rest)
    return "\n".join(out) + "\n"


def central_log() -> str:
    """
    The central log server (clock right, logs in UTC): db01's syslog lines while it was up, plus
    its own and web01's routine lines (so it is the bigger log, the one ARIXA trusts as reference).
    """
    down = [datetime.strptime(f"2026-10-09 {x}", "%Y-%m-%d %H:%M:%S") for x in CENTRAL_DOWN]
    rows = []
    for t, rest in true_lines():
        if t is None or rest.startswith("<") or "chronyd" in rest or down[0] <= t < down[1]:
            continue
        rows.append((t - NEW_YORK, f" db01{rest[rest.index(' db01') + 5:]}"))
    for i, hh in enumerate(("03:17:01", "04:17:01", "05:17:01", "06:17:01")):
        utc = datetime.strptime(f"2026-10-09 {hh}", "%Y-%m-%d %H:%M:%S") + timedelta(hours=5)
        rows.append((utc, f" web01 CRON[{3100 + i}]: pam_unix(cron:session): session opened for user root by (uid=0)"))
        rows.append((utc + timedelta(seconds=1), f" web01 CRON[{3100 + i}]: pam_unix(cron:session): session closed for user root"))
        rows.append((utc + timedelta(seconds=30), f" logsrv rsyslogd[455]: imtcp: {120 + i} messages received in the last hour"))
    rows.sort()
    return "\n".join(f"{t.strftime('%Y-%m-%dT%H:%M:%SZ')}{rest}" for t, rest in rows) + "\n"


def story(conn, db_source: str):
    """(pivot gap in s, R6 accounts) using only db01's own copy of its lines."""
    shell = conn.execute("SELECT MIN(timestamp_utc) FROM timeline_events WHERE raw_log LIKE '%avatar.php?cmd=%'").fetchone()[0]
    login = conn.execute("SELECT MIN(timestamp_utc) FROM timeline_events WHERE source_file = ? AND "
                         "raw_log LIKE '%Accepted password for dbadmin%'", (db_source,)).fetchone()[0]
    db_ids = {r[0] for r in conn.execute("SELECT id FROM timeline_events WHERE source_file = ?", (db_source,))}
    r6 = set()
    for user, ids in conn.execute("SELECT username, event_ids FROM detections WHERE rule = 'R6-lateral-movement'"):
        if db_ids & set(json.loads(ids) if isinstance(ids, str) else ids or []):
            r6.add(user or "?")
    gap = (datetime.fromisoformat(login.replace("Z", "+00:00")) -
           datetime.fromisoformat(shell.replace("Z", "+00:00"))).total_seconds()
    return gap, sorted(r6)


def score(gap, r6):
    return {"gap": gap, "r6": r6, "ok": gap >= 0 and r6 == ["dbadmin"]}


def one_case(work: Path, e: int, evidence: str, n: int) -> dict:
    case = work / f"run{n}"
    folder = case / "logs" / "scenario3_multi_timezone"     # same folder name -> same time-zone settings
    folder.mkdir(parents=True)
    shutil.copyfile(SCEN / "web01_access.log", folder / "web01_access.log")
    db01 = folder / "db01_auth.log"
    db01.write_text(db01_log(e, evidence == "sync"), encoding="utf-8")
    per_file = {}
    if evidence == "shared":
        central = folder / "logsrv_central.log"
        central.write_text(central_log(), encoding="utf-8")
        per_file[central] = {"timezone": "UTC", "skew_seconds": 0}
    validate._point_config_at(case)
    from src import clockcheck, database, evidence as ev, normalize, pipeline
    per_file[db01] = {"timezone": normalize.settings_for(db01)["timezone"], "skew_seconds": 0}
    pipeline.ingest([folder], verbose=False, per_file=per_file)
    source = ev.source_label(db01)
    conn = database.connect()
    before = score(*story(conn, source))
    found = [f for f in clockcheck.check(conn, pipeline.load_source_settings()) if f["source"] == source]
    conn.close()
    est = found[0]["suggested_skew"] if found else None
    after = before
    if found and found[0]["status"] == "suggest":
        pipeline.reparse_source(source, est, "wrong clock test")
        conn = database.connect()
        after = score(*story(conn, source))
        conn.close()
    return {"before": before, "after": after, "estimate": est,
            "kind": found[0]["kind"] if found else None,
            "confidence": found[0]["confidence"] if found else None}


def main():
    saved = {k: getattr(config, k) for k in validate.PATH_SETTINGS}
    work = Path(tempfile.mkdtemp(prefix="wrong_clock_test_"))
    rows, n = [], 0
    t0 = time.perf_counter()
    try:
        for e in ERRORS:
            runs = {}
            for evidence in ("sync", "shared", "none"):
                n += 1
                runs[evidence] = one_case(work, e, evidence, n)
            rows.append({
                "clock_error_s": e,
                "old": runs["none"]["before"],
                "arixa_sync": dict(runs["sync"]["after"], estimate=runs["sync"]["estimate"]),
                "arixa_shared": dict(runs["shared"]["after"], estimate=runs["shared"]["estimate"],
                                     confidence=runs["shared"]["confidence"]),
                "arixa_none": dict(runs["none"]["after"], estimate=runs["none"]["estimate"]),
                "old_with_sync_file": runs["sync"]["before"]["ok"],      # sanity: same as "old"
            })
    finally:
        for k, v in saved.items():
            setattr(config, k, v)
        shutil.rmtree(work, ignore_errors=True)
    secs = time.perf_counter() - t0

    (HERE / "results.json").write_text(json.dumps({
        "scenario": "scenario3_multi_timezone", "pivot_gap_s": PIVOT_GAP,
        "lateral_window_s": config.LATERAL_WINDOW_SECONDS, "engine_runs": n,
        "seconds": round(secs, 1), "rows": rows}, indent=1), encoding="utf-8")
    with open(HERE / "results.csv", "w", newline="", encoding="utf-8") as f:
        w = csv.writer(f)
        w.writerow(["clock_error_s"] + [f"{c}_{k}" for c in CONDITIONS for k in ("ok", "gap_s", "r6")]
                   + ["sync_estimate_s", "shared_estimate_s", "shared_confidence"])
        for r in rows:
            w.writerow([r["clock_error_s"]] + [v for c in CONDITIONS for v in
                                               (r[c]["ok"], int(r[c]["gap"]), "+".join(r[c]["r6"]))]
                       + [r["arixa_sync"]["estimate"], r["arixa_shared"]["estimate"], r["arixa_shared"]["confidence"]])

    print(f"{'error(s)':>9} | " + " | ".join(f"{c:>14}" for c in CONDITIONS) + " | est sync/shared")
    for r in rows:
        cells = " | ".join(f"{('RIGHT' if r[c]['ok'] else 'WRONG'):>6} {int(r[c]['gap']):>6}s" for c in CONDITIONS)
        print(f"{r['clock_error_s']:>9} | {cells} | {r['arixa_sync']['estimate']}/{r['arixa_shared']['estimate']}")
    for c in CONDITIONS:
        print(f"{c:>14}: right at {sum(r[c]['ok'] for r in rows)}/{len(rows)} clock errors")
    print(f"engine runs={n} seconds={secs:.1f}")


if __name__ == "__main__":
    main()

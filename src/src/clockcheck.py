"""
clockcheck.py - find wrong server clocks from the logs themselves, so the skew is not a guess.

Two kinds of evidence, strongest first:

 1. Clock-sync lines. A server that corrects its own clock usually logs by how much:
      chronyd   "System clock wrong by 180.000412 seconds, adjustment started"
      chronyd   "System clock was stepped by 180.000412 seconds"
      ntpd      "time reset +180.000412 s"   /   "adjusting local clock by 180.000412s"
      ntpdate   "step time server 192.0.2.1 offset 180.000412 sec"
      Windows   Security 4616 "The system time was changed" (PreviousTime -> NewTime)
                Kernel-General 1 "The system time has changed" (OldTime -> NewTime)
    The number is the correction the server measured itself: +180 means its clock was 3 minutes
    SLOW, so 180 s must be ADDED to every time it wrote before that line (the same meaning as
    skew_seconds in config.py).

 2. The same record in two sources. When two logs hold copies of the same line (a server's auth.log
    and the central syslog copy, a journald export next to the text log, a load balancer and the
    web server logging the same request), both copies must have the same UTC time. The median gap
    between the copies is the clock or time-zone error between the two sources.

"An attack step cannot appear before the step that caused it" is deliberately NOT used: the order
of events is exactly what this check is there to establish, so using it would be circular.

Nothing is changed automatically. The analyst reads the evidence and presses Apply, which re-parses
the read-only evidence copy (pipeline.reparse_source) and records the change in the chain of custody.
"""
import gzip
import re
import statistics
from collections import defaultdict

from src import database, normalize, parsers

MIN_SECONDS = 1.0       # corrections smaller than this are normal NTP noise
TOLERANCE = 2.0         # applied skew within this many seconds of the evidence = consistent

# (pattern, tool, how the correction was made)
#   "step": the clock jumped at that line, so lines AFTER it are already right
#   "slew": the clock was sped up / slowed down from that line on, so lines just after it are partly off
#   "measure": checked only, not corrected (chronyd -Q), so lines before AND after it have the error
SYNC_PATTERNS = [
    # chronyd -Q (check only): measured, NOT corrected, so every line of the file has this error
    (re.compile(r"System clock wrong by (?P<n>[+-]?\d+(?:\.\d+)?) seconds \(ignored\)"), "chronyd", "measure"),
    (re.compile(r"System clock wrong by (?P<n>[+-]?\d+(?:\.\d+)?) seconds"), "chronyd", "slew"),
    (re.compile(r"System clock was stepped by (?P<n>[+-]?\d+(?:\.\d+)?) seconds"), "chronyd", "step"),
    (re.compile(r"\btime reset (?P<n>[+-]?\d+(?:\.\d+)?) ?s\b"), "ntpd", "step"),
    (re.compile(r"\badjusting local clock by (?P<n>[+-]?\d+(?:\.\d+)?) ?s\b"), "ntpd", "slew"),
    (re.compile(r"\b(?P<how>step|adjust) time server \S+ offset (?P<n>[+-]?\d+(?:\.\d+)?) sec"), "ntpdate", None),
]
SYNC_HINT = re.compile(r"clock|time reset|time server|<EventID>(?:4616|1)<|4616|Kernel-General")
SYNC_SQL_HINTS = ["%clock%", "%time reset%", "%time server%", "%<EventID>1<%", "%4616%", "%Kernel-General%"]
WINDOWS_TIME_CHANGE = {4616: ("PreviousTime", "NewTime"), 1: ("OldTime", "NewTime")}


# ---------------------------------------------------------------------------
# 1. Clock-sync lines
# ---------------------------------------------------------------------------
def sync_correction(text: str):
    """(seconds to add, tool, 'step'/'slew') if the line is a clock-sync message, else None."""
    for pattern, tool, how in SYNC_PATTERNS:
        m = pattern.search(text)
        if m:
            return float(m.group("n")), tool, how or ("step" if m.group("how") == "step" else "slew")
    return None


def _windows_time_change(raw: str):
    """A Windows 'system time changed' event -> (seconds to add, tool, 'step'), else None."""
    try:
        ev = parsers.read_windows(raw)
    except ValueError:
        return None
    if not ev or _int(ev.get("id")) not in WINDOWS_TIME_CHANGE:
        return None
    if _int(ev.get("id")) == 1 and "Kernel-General" not in (ev.get("provider") or ""):
        return None                                  # event ID 1 means something else in other providers
    old_key, new_key = WINDOWS_TIME_CHANGE[_int(ev["id"])]
    d = ev.get("data") or {}
    try:
        old, _ = normalize.iso_to_utc(d[old_key], "UTC")
        new, _ = normalize.iso_to_utc(d[new_key], "UTC")
    except (KeyError, ValueError, TypeError, IndexError):
        return None
    return (new - old).total_seconds(), f"Windows event {ev['id']}", "step"


def _int(value):
    try:
        return int(value)
    except (TypeError, ValueError):
        return None


def _sync_lines(conn):
    """{source: [{"utc", "id", "correction", "tool", "how", "raw"}]} for every clock-sync line stored."""
    found = defaultdict(list)
    # SQLite narrows millions of lines down to the few that could match SYNC_HINT (LIKE is a
    # case-insensitive superset of it); the exact patterns then run in Python on those few.
    for e in conn.execute("SELECT id, timestamp_utc, source_file, log_format, raw_log FROM timeline_events "
                          "WHERE " + " OR ".join(["raw_log LIKE ?"] * len(SYNC_SQL_HINTS)) +
                          " ORDER BY timestamp_utc, id", SYNC_SQL_HINTS):
        raw = e["raw_log"]
        if not SYNC_HINT.search(raw):
            continue
        hit = _windows_time_change(raw) if e["log_format"] == parsers.WINEVT else sync_correction(raw)
        # A small check-only reading is kept too: after a clock was put right it shows the error is gone.
        if hit and (abs(hit[0]) >= MIN_SECONDS or hit[2] == "measure"):
            found[e["source_file"]].append({"utc": e["timestamp_utc"], "id": e["id"], "correction": hit[0],
                                            "tool": hit[1], "how": hit[2], "raw": raw})
    # a source whose clock was never measured off by MIN_SECONDS or more has nothing to report
    return {k: v for k, v in found.items() if any(abs(x["correction"]) >= MIN_SECONDS for x in v)}


def scan_bytes(data: bytes):
    """
    Look for a clock-sync line in a file BEFORE it is analysed (the dashboard uses this to pre-fill
    the skew of a dropped file). Returns {"correction", "tool", "how", "line"} for the first one, or None.
    """
    if data[:2] == b"\x1f\x8b":
        try:
            data = gzip.decompress(data)
        except (OSError, EOFError):
            return None
    if data[:8] == parsers.EVTX_MAGIC:
        return None                       # binary .evtx: found after analysis instead
    for line in data.decode("utf-8", "replace").splitlines():
        if not SYNC_HINT.search(line):
            continue
        hit = _windows_time_change(line) if line.lstrip()[:1] in "<{" else sync_correction(line)
        if hit and abs(hit[0]) >= MIN_SECONDS:
            return {"correction": hit[0], "tool": hit[1], "how": hit[2], "line": line.strip()[:300]}
    return None


# ---------------------------------------------------------------------------
# 2. The same record in two sources
# ---------------------------------------------------------------------------
def fingerprint(log_format: str, raw: str):
    """What a line says, without its time: two copies of one record share it. None if unusable."""
    if log_format == parsers.ACCESS:
        m = parsers.ACCESS_RE.match(raw)
        return ("web", raw.replace(m.group("time"), "", 1)) if m else None
    if log_format == parsers.AUTH:
        m = parsers.SYSLOG_RE.match(raw) or parsers.ISO_SYSLOG_RE.match(raw)
        if m:
            g = m.groupdict()
            return ("sys", g["host"].split(".")[0].lower(), g["program"], g["message"].strip())
        rec = parsers._json_object(raw)
        j = parsers.read_journald(rec) if rec else None
        if j:
            return ("sys", str(j["host"] or "").split(".")[0].lower(), j["program"], j["message"].strip())
    return None


FAMILY = {parsers.ACCESS: "web", parsers.AUTH: "sys"}


def _shared_records(conn):
    """
    {(source_a, source_b): [seconds b is later than a, per shared record]}

    Only sources of the same kind can share records (two web logs, two syslogs), so nothing is
    read unless there are at least two of a kind. The matching runs in a temporary SQLite table
    (on disk, not in memory): a 64-bit hash of each fingerprint, its source and its time. So a
    timeline of millions of lines is checked in a few seconds and without holding it in memory.
    """
    by_family = defaultdict(list)
    for r in conn.execute("SELECT DISTINCT source_file, log_format FROM timeline_events"):
        if r["log_format"] in FAMILY:
            by_family[FAMILY[r["log_format"]]].append(r["source_file"])
    sources = sorted({s for group in by_family.values() if len(group) > 1 for s in group})
    if not sources:
        return {}

    def rows():
        marks = ",".join("?" * len(sources))
        for r in conn.execute(f"SELECT source_file, log_format, raw_log, timestamp_utc FROM timeline_events "
                              f"WHERE source_file IN ({marks})", sources):
            fp = fingerprint(r["log_format"], r["raw_log"])
            if fp:
                yield hash(fp), r["source_file"], r["timestamp_utc"]

    conn.execute("DROP TABLE IF EXISTS temp.clock_fp")
    conn.execute("CREATE TEMP TABLE clock_fp (h INTEGER, src TEXT, utc TEXT)")
    try:
        with conn:
            conn.executemany("INSERT INTO temp.clock_fp VALUES (?,?,?)", rows())
        pairs = defaultdict(list)
        group, current = [], None

        def flush():
            for i, (a, ta) in enumerate(group):          # sources are sorted, so a < b
                for b, tb in group[i + 1:]:
                    pairs[(a, b)].append((normalize.from_iso(tb) - normalize.from_iso(ta)).total_seconds())

        # A record that repeats within one source is ambiguous, so only once-per-source copies count.
        for h, src, utc in conn.execute("SELECT h, src, MIN(utc) FROM temp.clock_fp GROUP BY h, src "
                                        "HAVING COUNT(*) = 1 ORDER BY h, src"):
            if h != current:
                flush()
                group, current = [], h
            group.append((src, utc))
        flush()
        return pairs
    finally:
        conn.execute("DROP TABLE IF EXISTS temp.clock_fp")


def _looks_like_time_zone(seconds: float) -> bool:
    """Whole quarter-hours of an hour or more: a wrong time zone, not a drifting clock."""
    return abs(seconds) >= 1800 and min(abs(seconds) % 900, 900 - abs(seconds) % 900) <= 60


# ---------------------------------------------------------------------------
# The check
# ---------------------------------------------------------------------------
def check(conn, settings: dict) -> list[dict]:
    """
    Every clock finding for the current timeline. `settings` is pipeline.load_source_settings():
    the skew each source was parsed with. Each finding says what to set the skew to and why.
    """
    findings = []
    events_per_source = {r["source_file"]: r["n"] for r in conn.execute(
        "SELECT source_file, COUNT(*) AS n FROM timeline_events GROUP BY source_file")}

    for source, lines in sorted(_sync_lines(conn).items()):
        applied = (settings.get(source) or {}).get("skew_seconds", 0) or 0
        measures = [x for x in lines if x["how"] == "measure"]
        if measures:
            findings.append(_measured(conn, source, measures, applied))
            continue
        lines = [x for x in lines if abs(x["correction"]) >= MIN_SECONDS]
        first = min(lines, key=lambda x: (x["utc"], x["id"]))
        n = first["correction"]
        later = conn.execute("SELECT COUNT(*) FROM timeline_events WHERE source_file = ? AND "
                             "(timestamp_utc > ? OR (timestamp_utc = ? AND id > ?))",
                             (source, first["utc"], first["utc"], first["id"])).fetchone()[0]
        why = (f"{first['tool']} on this server measured its own clock {abs(n):.3f} s "
               f"{'slow' if n > 0 else 'fast'}, so {n:+.0f} s must be added to the times it wrote before "
               f"that line.")
        if later:
            why += (f" {later} line(s) come after it and were written with the clock already "
                    f"{'stepped' if first['how'] == 'step' else 'being corrected'}: a skew for the whole "
                    f"file shifts them too far, so check them by hand.")
        findings.append(_finding(source, "sync", round(n), applied, "high" if not later else "medium",
                                 why, [x["raw"] for x in lines[:3]], after=later))

    for (a, b), deltas in sorted(_shared_records(conn).items()):
        if len(deltas) < 2:
            continue
        median = statistics.median(deltas)
        spread = statistics.median(abs(d - median) for d in deltas)
        confidence = ("high" if len(deltas) >= 5 and spread <= 2 else
                      "medium" if len(deltas) >= 3 and spread <= 10 else "low")
        # Correct the source with fewer events against the bigger one (usually the central copy).
        ref, fix = (a, b) if events_per_source.get(a, 0) >= events_per_source.get(b, 0) else (b, a)
        lag = median if fix == b else -median          # seconds `fix` is AHEAD of `ref`
        applied = (settings.get(fix) or {}).get("skew_seconds", 0) or 0
        why = (f"{len(deltas)} records appear in both {ref} and {fix}; the copies in {fix} are "
               f"{abs(lag):.0f} s {'later' if lag > 0 else 'earlier'} (median, spread +/-{spread:.0f} s).")
        if _looks_like_time_zone(lag):
            why += f" That is a whole {abs(lag) / 3600:g} h: check the time zone chosen for {fix}."
        findings.append(_finding(fix, "pair", round(applied - lag), applied, confidence, why, [],
                                 reference=ref, matches=len(deltas), spread=spread))
    return findings


def _off_words(n: float) -> str:
    return "right (within 1 s)" if abs(n) < MIN_SECONDS else f"{abs(n):.3f} s {'slow' if n > 0 else 'fast'}"


def _measured(conn, source, measures, applied) -> dict:
    """
    Check-only readings (chronyd -Q): the clock was measured, not corrected, so each reading holds for
    the lines around it. The newest reading is the clock as it is now. When the readings changed (someone
    set the clock while the server was logging) the lines written before the change carry the old error,
    and one skew for the whole file cannot put both parts right: that is said, not hidden.
    """
    measures = sorted(measures, key=lambda x: x["id"])      # file order: a changed clock breaks time order
    n = measures[-1]["correction"]
    i = len(measures) - 1
    while i > 0 and abs(measures[i - 1]["correction"] - n) <= TOLERANCE:
        i -= 1
    tool = measures[-1]["tool"]
    shown = round(n) if abs(n) >= MIN_SECONDS else 0
    why = (f"{tool} checked this server's clock against a time server and found it {_off_words(n)} "
           f"without correcting it, so {shown:+d} s must be added to every time this server wrote")
    if i == 0:
        return _finding(source, "sync", shown, applied, "high", why + ".", [x["raw"] for x in measures[:3]],
                        after=0)
    since = measures[i]
    before = conn.execute("SELECT COUNT(*) FROM timeline_events WHERE source_file = ? AND id < ?",
                          (source, since["id"])).fetchone()[0]
    prev = measures[i - 1]["correction"]
    changes = sum(1 for a, b in zip(measures, measures[1:]) if abs(a["correction"] - b["correction"]) > TOLERANCE)
    why += (f" from its newest reading on. The clock was changed while the server was logging "
            f"({changes} change{'s' if changes != 1 else ''}): the reading before was {_off_words(prev)}, so the "
            f"{before} line(s) written before the change need "
            f"{(round(prev) if abs(prev) >= MIN_SECONDS else 0):+d} s instead. A skew for the whole file puts "
            f"only the lines after the change right; check the earlier ones by hand.")
    return _finding(source, "sync", shown, applied, "medium", why,
                    [measures[i - 1]["raw"], since["raw"]], after=0, before=before, changed=changes)


def _finding(source, kind, suggested, applied, confidence, why, evidence, **extra) -> dict:
    status = "consistent" if abs(suggested - applied) <= TOLERANCE else "suggest"
    return {"source": source, "kind": kind, "suggested_skew": suggested, "applied_skew": applied,
            "status": status, "confidence": confidence, "explain": why, "evidence": evidence, **extra}


def summary_line(f: dict) -> str:
    """One line for the CLI and the report."""
    if f["status"] == "consistent":
        return (f"{f['source']}: skew {f['applied_skew']:+d} s matches the evidence "
                f"({f['kind']}, {f['confidence']} confidence)")
    return (f"{f['source']}: set skew to {f['suggested_skew']:+d} s (now {f['applied_skew']:+d} s; "
            f"{f['kind']}, {f['confidence']} confidence)")


# ---------------------------------------------------------------------------
# Per-server clock status and "order not proven"
# ---------------------------------------------------------------------------
# How far a server's times may still be off, in seconds, after what the evidence shows.
CONFIDENCE_SECONDS = {"high": TOLERANCE, "medium": 10.0, "low": 30.0}
# A clock that nothing in the logs checks: allow 5 minutes, the clock difference Kerberos and Active
# Directory accept by default. Unsynced machines are often off by more; this is the cautious minimum.
UNCHECKED_SECONDS = 300.0
ORDER_FLAG_LIMIT = 200          # pairs listed in full; the count covers all of them

OWN_STEP = "its own events on another server"
HOW_FOUND = {"sync": "clock-sync line in its own log", "pair": "records shared with another log"}


def _best(findings: list):
    """The strongest finding for one source: a sync line before a shared-record match, then confidence."""
    rank = {"high": 0, "medium": 1, "low": 2}
    return min(findings, key=lambda f: (f["kind"] != "sync", rank.get(f["confidence"], 3)))


def _uncertainty(f) -> float:
    """Seconds this source's times may be off by, given its best finding (None = never checked)."""
    if f is None:
        return UNCHECKED_SECONDS
    base = CONFIDENCE_SECONDS.get(f["confidence"], CONFIDENCE_SECONDS["low"])
    if f["kind"] == "pair":
        base = max(base, 2 * float(f.get("spread") or 0))
    # A measured error that has not been applied yet is still in every time this source wrote.
    return base + abs(f["suggested_skew"] - f["applied_skew"])


def server_status(conn, settings: dict, findings: list | None = None) -> list[dict]:
    """
    One row for EVERY source in the timeline, checked or not:
      checked      True when a sync line or shared records measured its clock
      how          "sync" / "pair" / None, and how_text in plain words
      error        the measured clock error in seconds (+ = clock was slow), None if unchecked
      applied      the skew the source is parsed with now
      state        "ok" (fix applied), "fix" (evidence says change the skew), "unchecked"
      confidence   high / medium / low / none
      uncertainty  +/- seconds its times may still be off
    """
    if findings is None:
        findings = check(conn, settings)
    by_source = defaultdict(list)
    for f in findings:
        by_source[f["source"]].append(f)
    rows = []
    for r in conn.execute("SELECT source_file, COUNT(*) AS n, MIN(timestamp_utc) AS first, "
                          "MAX(timestamp_utc) AS last FROM timeline_events GROUP BY source_file "
                          "ORDER BY source_file"):
        source = r["source_file"]
        cfg = settings.get(source) or {}
        f = _best(by_source[source]) if by_source.get(source) else None
        row = {"source": source, "host": cfg.get("host") or "", "events": r["n"],
               "applied": cfg.get("skew_seconds", 0) or 0, "timezone": cfg.get("timezone") or "",
               "checked": f is not None, "how": f["kind"] if f else None,
               "how_text": HOW_FOUND[f["kind"]] if f else "no clock evidence in this log",
               "error": f["suggested_skew"] if f else None,
               "confidence": f["confidence"] if f else "none",
               "state": "unchecked" if f is None else ("ok" if f["status"] == "consistent" else "fix"),
               "uncertainty": round(_uncertainty(f), 1),
               "explain": f["explain"] if f else
               (f"Nothing in this log shows whether its clock was right, so its times may be off by "
                f"+/-{UNCHECKED_SECONDS / 60:g} min or more."),
               "evidence": (f["evidence"][:1] if f else []),
               "reference": f.get("reference") if f else None}
        rows.append(row)
    return rows


def _short(source: str) -> str:
    return source.replace("\\", "/").rsplit("/", 1)[-1]


def order_flags(conn, status: list[dict], detections: list | None = None) -> dict:
    """
    Pairs of attack events whose order the clocks cannot prove.

    Two events from DIFFERENT sources are "order not proven" when the time between them is smaller
    than the two clocks' uncertainties added together: within that margin either could really have
    come first. Events from one source keep their order (one clock, one sequence). Only events
    behind detections are compared, because those are the steps an analyst reads as a story.

    Returns {"pairs": [...], "count": n, "events": {event_id: note}, "steps": {detection_id: note}}.
    """
    if detections is None:
        detections = database.get_detections(conn)
    unc = {s["source"]: s["uncertainty"] for s in status}
    checked = {s["source"]: s["checked"] for s in status}
    det_of = defaultdict(list)
    for d in detections:
        for i in d["event_ids"]:
            det_of[i].append(d)
    if not det_of:
        return {"pairs": [], "count": 0, "events": {}, "steps": {}}
    ids = sorted(det_of)
    rows = []
    for start in range(0, len(ids), 900):                      # SQLite's limit on ? per query
        chunk = ids[start:start + 900]
        rows += conn.execute(f"SELECT id, timestamp_utc, source_file, event_summary FROM timeline_events WHERE id IN "
                             f"({','.join('?' * len(chunk))})", chunk).fetchall()
    events = sorted(((normalize.from_iso(r["timestamp_utc"]), r["id"], r["source_file"]) for r in rows))
    summary = {r["id"]: r["event_summary"] for r in rows}

    pairs, count, event_notes, step_notes = [], 0, {}, {}
    last_by_source = {}                                         # source -> (time, id) of its latest event
    for t, eid, src in events:
        for other, (t0, oid) in last_by_source.items():
            if other == src:
                continue
            gap = (t - t0).total_seconds()
            margin = unc.get(src, UNCHECKED_SECONDS) + unc.get(other, UNCHECKED_SECONDS)
            if gap >= margin:
                continue
            count += 1
            unchecked = [s for s in (other, src) if not checked.get(s)]
            why = (f"{gap:.0f} s apart on two different clocks ({_short(other)} +/-{unc.get(other, 0):g} s, "
                   f"{_short(src)} +/-{unc.get(src, 0):g} s): either could have happened first.")
            if unchecked:
                why += f" Clock never checked: {', '.join(_short(s) for s in unchecked)}."
            first_d, second_d = det_of[oid][0], det_of[eid][0]
            pair = {"first_id": oid, "second_id": eid, "first_source": other, "second_source": src,
                    "first_time": t0.strftime("%Y-%m-%dT%H:%M:%SZ"), "second_time": t.strftime("%Y-%m-%dT%H:%M:%SZ"),
                    "gap": round(gap, 1), "margin": round(margin, 1),
                    "first_step": first_d["title"], "second_step": second_d["title"],
                    "first_event": summary.get(oid) or "", "second_event": summary.get(eid) or "",
                    "first_server": _short(other), "second_server": _short(src),
                    "first_rule": first_d["rule"], "second_rule": second_d["rule"],
                    "unchecked": unchecked, "why": why}
            if len(pairs) < ORDER_FLAG_LIMIT:
                pairs.append(pair)
            for a, b in ((oid, eid), (eid, oid)):
                event_notes.setdefault(a, {"other": b, "gap": pair["gap"], "margin": pair["margin"], "why": why})
            note = {"gap": pair["gap"], "margin": pair["margin"], "why": why}
            for da in det_of[oid]:
                for db in det_of[eid]:
                    if da.get("id") == db.get("id"):
                        # One step whose own events sit on two clocks (lateral movement): this note wins.
                        step_notes[da.get("id")] = {**note, "other": OWN_STEP, "own": True,
                                                    "servers": [_short(other), _short(src)]}
                        continue
                    step_notes.setdefault(da.get("id"), {**note, "other": db["title"], "own": False,
                                                         "servers": [_short(src)]})
                    step_notes.setdefault(db.get("id"), {**note, "other": da["title"], "own": False,
                                                         "servers": [_short(other)]})
        last_by_source[src] = (t, eid)
    return {"pairs": pairs, "count": count, "events": event_notes, "steps": step_notes}

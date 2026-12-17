"""
Tests for the clock check (src/clockcheck.py).   Run with:   python -m pytest -q
"""
import gzip
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import config  # noqa: E402
from src import clockcheck, database, evidence, pipeline, validate  # noqa: E402


@pytest.fixture()
def case(tmp_path):
    saved = {name: getattr(config, name) for name in validate.PATH_SETTINGS}
    validate._point_config_at(tmp_path / "case")
    yield tmp_path
    for name, value in saved.items():
        setattr(config, name, value)


@pytest.mark.parametrize("line, seconds, how", [
    ("Oct  9 05:02:12 db01 chronyd[612]: System clock wrong by 180.000412 seconds, adjustment started", 180.000412, "slew"),
    ("Oct  9 05:02:12 db01 chronyd[612]: System clock wrong by 180.000412 seconds (ignored)", 180.000412, "measure"),
    ("Oct  9 05:02:12 db01 chronyd[612]: System clock wrong by -2.5 seconds, adjustment started", -2.5, "slew"),
    ("Oct  9 05:02:12 db01 chronyd[612]: System clock was stepped by 75.000000 seconds", 75.0, "step"),
    ("Oct  9 05:02:12 db01 ntpd[612]: time reset +180.000412 s", 180.000412, "step"),
    ("Oct  9 05:02:12 db01 ntpd[612]: adjusting local clock by -12.25s", -12.25, "slew"),
    ("Oct  9 05:02:12 db01 ntpdate[612]: step time server 192.0.2.1 offset 180.000412 sec", 180.000412, "step"),
    ("Oct  9 05:02:12 db01 ntpdate[612]: adjust time server 192.0.2.1 offset -0.5 sec", -0.5, "slew"),
])
def test_clock_sync_lines(line, seconds, how):
    n, _, kind = clockcheck.sync_correction(line)
    assert n == pytest.approx(seconds) and kind == how


def test_ordinary_lines_are_not_clock_sync():
    assert clockcheck.sync_correction("Oct  9 05:00 h sshd[1]: Accepted password for clock from 1.2.3.4") is None


def test_windows_time_change_event():
    xml = ("<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'><System>"
           "<Provider Name='Microsoft-Windows-Security-Auditing'/><EventID>4616</EventID>"
           "<TimeCreated SystemTime='2026-10-10T06:00:00.0000000Z'/><Computer>FS01</Computer></System><EventData>"
           "<Data Name='PreviousTime'>2026-10-10T05:57:00.0000000Z</Data>"
           "<Data Name='NewTime'>2026-10-10T06:00:00.0000000Z</Data></EventData></Event>")
    assert clockcheck._windows_time_change(xml) == (180.0, "Windows event 4616", "step")
    assert clockcheck.scan_bytes(xml.encode())["correction"] == 180.0


def test_scan_bytes_reads_gzip_and_ignores_small_corrections():
    good = b"Oct  9 05:02:12 db01 chronyd[1]: System clock wrong by 180.0 seconds, adjustment started\n"
    assert clockcheck.scan_bytes(gzip.compress(b"x\n" + good))["correction"] == 180.0
    noise = b"Oct  9 05:02:12 db01 chronyd[1]: System clock wrong by 0.000231 seconds, adjustment started\n"
    assert clockcheck.scan_bytes(noise) is None


def test_scenario3_blind_clock_check_finds_180_seconds(case):
    proof = validate.clock_proof()
    assert proof["passed"] and proof["found_skew"] == 180
    assert "R6-lateral-movement" in proof["rules_restored"]
    actions = [e["action"] for e in evidence.custody_entries()]
    assert "SKEW_APPLIED" in actions and evidence.verify_custody()["status"] == "OK"


def test_records_shared_between_two_sources_reveal_the_offset(case, tmp_path):
    # The same sshd lines, once from the server and once from the central log host whose copy is
    # stamped by a clock 120 s fast.
    lines = [f"Oct  9 02:{m:02d}:10 web01 sshd[{900 + m}]: Accepted publickey for u{m} from 10.0.0.{m} port 5{m:04d} ssh2"
             for m in range(10, 16)]
    late = [l.replace(f"02:{m:02d}:10", f"02:{m + 2:02d}:10") for l, m in zip(lines, range(10, 16))]
    (tmp_path / "server").mkdir()
    (tmp_path / "central").mkdir()
    (tmp_path / "server" / "auth.log").write_text("\n".join(lines) + "\nOct  9 03:00:00 web01 CRON[1]: x\n",
                                                  encoding="utf-8")
    (tmp_path / "central" / "web01.log").write_text("\n".join(late) + "\n", encoding="utf-8")
    pipeline.ingest([tmp_path / "server" / "auth.log", tmp_path / "central" / "web01.log"], verbose=False,
                    overrides={"timezone": "UTC", "skew_seconds": 0})
    found = clockcheck.check(database.connect(), pipeline.load_source_settings())
    assert len(found) == 1
    f = found[0]
    assert f["kind"] == "pair" and f["source"].endswith("web01.log") and f["suggested_skew"] == -120
    assert f["matches"] == 6 and f["confidence"] == "high" and f["status"] == "suggest"


def test_a_whole_hour_offset_is_called_a_time_zone_problem():
    assert clockcheck._looks_like_time_zone(19800)          # +05:30
    assert clockcheck._looks_like_time_zone(-3600)
    assert not clockcheck._looks_like_time_zone(180)
    assert not clockcheck._looks_like_time_zone(2000)


def test_reparse_refuses_a_tampered_evidence_copy(case, tmp_path):
    log = tmp_path / "auth.log"
    log.write_text("Oct  9 02:00:00 h sshd[1]: Accepted password for a from 10.0.0.1 port 1 ssh2\n", encoding="utf-8")
    pipeline.ingest([log], verbose=False)
    source = next(iter(pipeline.load_source_settings()))
    copy = evidence.evidence_path(evidence.load_manifest()[0])
    copy.chmod(0o666)
    copy.write_text("tampered\n", encoding="utf-8")
    with pytest.raises(ValueError):
        pipeline.reparse_source(source, 60)


# ---------------------------------------------------------------------------
# Per-server clock status and "order not proven"
# ---------------------------------------------------------------------------
READY = config.PROJECT_DIR.parent / "SAMPLE_LOGS_READY_TO_USE"


def _multi_server_case():
    pipeline.ingest([READY / "03A_Web_Server_London_access.log"], verbose=False,
                    overrides={"timezone": "Europe/London", "skew_seconds": 0})
    pipeline.ingest([READY / "03B_Database_Server_NewYork_auth.log"], verbose=False,
                    overrides={"timezone": "America/New_York", "skew_seconds": 180})
    conn = database.connect()
    return conn, clockcheck.server_status(conn, pipeline.load_source_settings())


def test_every_server_gets_a_clock_status(case):
    conn, status = _multi_server_case()
    by = {s["source"].rsplit("/", 1)[-1]: s for s in status}
    web, db = by["03A_Web_Server_London_access.log"], by["03B_Database_Server_NewYork_auth.log"]
    assert not web["checked"] and web["state"] == "unchecked" and web["confidence"] == "none"
    assert web["error"] is None and web["uncertainty"] == clockcheck.UNCHECKED_SECONDS
    assert db["checked"] and db["how"] == "sync" and db["error"] == 180 and db["applied"] == 180
    assert db["state"] == "ok" and db["confidence"] == "high" and db["uncertainty"] == clockcheck.TOLERANCE


def test_web_shell_then_database_login_is_order_not_proven_when_a_clock_is_unchecked(case):
    conn, status = _multi_server_case()
    flags = clockcheck.order_flags(conn, status)
    assert flags["count"] >= 1
    rules = {(p["first_rule"], p["second_rule"]) for p in flags["pairs"]}
    assert any("R6-lateral-movement" in pair for pair in rules)
    p = flags["pairs"][0]
    assert p["first_source"] != p["second_source"] and p["gap"] < p["margin"]
    assert "03A_Web_Server_London_access.log" in p["why"] and "never checked" in p["why"]
    lateral = next(d for d in database.get_detections(conn) if d["rule"] == "R6-lateral-movement")
    assert flags["steps"][lateral["id"]]["other"] == clockcheck.OWN_STEP
    assert set(flags["events"]) <= {i for d in database.get_detections(conn) for i in d["event_ids"]}


def test_order_is_proven_once_both_clocks_are_checked(case):
    conn, status = _multi_server_case()
    for s in status:                                     # as if the web server's clock had been checked too
        s.update(checked=True, uncertainty=clockcheck.TOLERANCE)
    assert clockcheck.order_flags(conn, status)["count"] == 0


def test_events_from_one_server_keep_their_order(case):
    pipeline.ingest([READY / "01_SSH_BruteForce_and_AdminTakeover_auth.log"], verbose=False,
                    overrides={"timezone": "Asia/Kolkata", "skew_seconds": 0})
    conn = database.connect()
    status = clockcheck.server_status(conn, pipeline.load_source_settings())
    assert len(status) == 1 and not status[0]["checked"]
    assert clockcheck.order_flags(conn, status)["count"] == 0


def test_a_measured_error_not_yet_applied_widens_the_margin():
    f = {"kind": "sync", "confidence": "high", "suggested_skew": 180, "applied_skew": 0}
    assert clockcheck._uncertainty(f) == 182
    assert clockcheck._uncertainty({**f, "applied_skew": 180}) == clockcheck.TOLERANCE
    assert clockcheck._uncertainty(None) == clockcheck.UNCHECKED_SECONDS
    pair = {"kind": "pair", "confidence": "high", "suggested_skew": 0, "applied_skew": 0, "spread": 4}
    assert clockcheck._uncertainty(pair) == 8


# ---------------------------------------------------------------------------
# A clock changed while the server was logging (the Live Lab's clock control)
# ---------------------------------------------------------------------------
def _measured_case(tmp_path, readings, skew=0):
    """auth.log with a check-only chronyd reading, then one sshd line, for each value in `readings`."""
    lines = []
    for k, n in enumerate(readings):
        lines.append(f"Oct  9 05:{2 * k:02d}:00 db01 chronyd[61]: System clock wrong by {n:.6f} seconds (ignored)")
        lines.append(f"Oct  9 05:{2 * k + 1:02d}:00 db01 sshd[{k + 1}]: Accepted password for a from 10.0.0.1 port {k + 1} ssh2")
    log = tmp_path / "auth.log"
    log.write_text("\n".join(lines) + "\n", encoding="utf-8")
    pipeline.ingest([log], verbose=False, overrides={"timezone": "UTC", "skew_seconds": skew})
    return clockcheck.check(database.connect(), pipeline.load_source_settings())


def test_a_steady_measured_clock_is_one_high_confidence_finding(case, tmp_path):
    (f,) = _measured_case(tmp_path, [180.000412, 180.000412, 180.000412])
    assert f["suggested_skew"] == 180 and f["confidence"] == "high" and f["status"] == "suggest"
    assert "changed" not in f and "changed while" not in f["explain"]


def test_a_clock_changed_mid_log_uses_the_newest_reading_and_says_so(case, tmp_path):
    (f,) = _measured_case(tmp_path, [180.000412, 180.000412, -299.999588, -299.999588])
    assert f["suggested_skew"] == -300 and f["confidence"] == "medium"
    assert f["changed"] == 1 and f["before"] == 4                 # 2 readings + 2 sshd lines before the change
    assert "180.000 s slow" in f["explain"] and "300.000 s fast" in f["explain"]
    assert "check the earlier ones by hand" in f["explain"]
    assert "-299.999588" in f["evidence"][1] and "180.000412" in f["evidence"][0]


def test_a_clock_put_right_again_is_seen(case, tmp_path):
    (f,) = _measured_case(tmp_path, [180.000412, 0.000412], skew=180)
    assert f["suggested_skew"] == 0 and f["applied_skew"] == 180 and f["status"] == "suggest"
    assert "right (within 1 s)" in f["explain"]


def test_a_clock_that_was_always_right_is_not_a_finding(case, tmp_path):
    assert _measured_case(tmp_path, [0.000412, 0.000412]) == []

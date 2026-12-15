"""
Tests for the exports (src/exports.py) and the case bundle.   Run with:   python -m pytest -q
"""
import csv
import io
import json
import re
import sys
import zipfile
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import config  # noqa: E402
from src import database, exports, pipeline, report, validate  # noqa: E402

ID_RE = re.compile(r"^[a-z0-9-]+--[0-9a-f]{8}-[0-9a-f]{4}-[45][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$")


@pytest.fixture(scope="module")
def conn(tmp_path_factory):
    saved = {name: getattr(config, name) for name in validate.PATH_SETTINGS}
    validate._point_config_at(tmp_path_factory.mktemp("case"))
    pipeline.ingest([config.SAMPLE_LOGS_DIR / "scenario1_ssh_bruteforce",
                     config.SAMPLE_LOGS_DIR / "scenario3_multi_timezone"], verbose=False)
    c = database.connect()
    yield c
    c.close()
    for name, value in saved.items():
        setattr(config, name, value)


def test_timesketch_has_required_fields_and_tags(conn):
    out = io.StringIO()
    n = exports.timesketch_jsonl(conn, out)
    rows = [json.loads(line) for line in out.getvalue().splitlines()]
    assert n == len(rows) == database.stats(conn)["events"]
    for r in rows:
        assert r["message"] and r["timestamp_desc"] == "Event Recorded" and r["raw_log"]
        assert re.match(r"^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d\+00:00$", r["datetime"])
    tagged = [r for r in rows if r.get("tag")]
    assert any("R1-brute-force" in r["tag"] for r in tagged)
    assert any("T1110" in r.get("mitre_attack", []) for r in tagged)


def test_l2t_csv_has_the_17_plaso_columns(conn):
    out = io.StringIO()
    n = exports.l2t_csv(conn, out)
    rows = list(csv.reader(io.StringIO(out.getvalue())))
    assert rows[0] == exports.L2T_HEADER and len(rows) == n + 1
    assert all(len(r) == 17 for r in rows)
    assert re.match(r"^\d\d/\d\d/\d{4}$", rows[1][0]) and rows[1][2] == "UTC"
    assert any("R1-brute-force" in r[14] for r in rows[1:])


def test_stix_bundle_has_only_external_attacker_ips(conn):
    b = exports.stix_bundle(conn)
    assert b["type"] == "bundle"
    ids = {o["id"] for o in b["objects"]}
    for o in b["objects"]:
        assert ID_RE.match(o["id"]), o["id"]
        if o["type"] != "ipv4-addr":
            assert o["spec_version"] == "2.1"
        for ref in [o.get("sighting_of_ref"), o.get("source_ref"), o.get("target_ref"), *o.get("object_refs", [])]:
            assert ref is None or ref in ids                    # every reference resolves inside the bundle
    patterns = [o["pattern"] for o in b["objects"] if o["type"] == "indicator"]
    assert "[ipv4-addr:value = '203.0.113.45']" in patterns
    assert not any("10.0.0." in p for p in patterns)           # the pivot is internal: not an IOC
    techniques = {r["external_id"] for o in b["objects"] if o["type"] == "attack-pattern"
                  for r in o["external_references"]}
    assert {"T1110", "T1078", "T1021.004"} <= techniques


@pytest.mark.parametrize("ip, external", [
    ("203.0.113.45", True), ("198.51.100.7", True), ("8.8.8.8", True), ("2001:db8::1", True),
    ("10.0.0.15", False), ("192.168.5.11", False), ("172.20.1.1", False), ("127.0.0.1", False),
    ("100.64.1.1", False), ("fe80::1", False), ("::ffff:10.0.0.1", False), ("not-an-ip", False),
])
def test_external_ip_rule(ip, external):
    assert exports.is_external(ip) is external


def test_case_bundle_contains_the_exports(conn):
    z = zipfile.ZipFile(io.BytesIO(report.build_case_bundle(conn)))
    names = set(z.namelist())
    assert {"exports/" + n for n in exports.FILES.values()} <= names
    assert json.loads(z.read("exports/iocs_stix2.json"))["type"] == "bundle"


def test_navigator_layer_is_v4_5_and_lists_every_technique(conn):
    layer = exports.navigator_layer(conn)
    assert layer["versions"]["layer"] == "4.5"
    assert layer["domain"] == "enterprise-attack"
    seen = {d["mitre"] for d in database.get_detections(conn) if d["mitre"]}
    assert seen and {t["techniqueID"] for t in layer["techniques"]} == seen
    for t in layer["techniques"]:
        assert 1 <= t["score"] <= 4
        assert re.fullmatch(r"#[0-9a-f]{6}", t["color"])
        assert re.fullmatch(r"T\d{4}(\.\d{3})?", t["techniqueID"])
        assert "tactic" not in t or re.fullmatch(r"[a-z-]+", t["tactic"])
    # the worst severity decides the score
    worst = {}
    for d in database.get_detections(conn):
        if d["mitre"]:
            worst[d["mitre"]] = max(worst.get(d["mitre"], 0), database.SEVERITY_RANK[d["severity"]])
    assert all(t["score"] == worst[t["techniqueID"]] + 1 for t in layer["techniques"])
    json.dumps(layer)                                     # serialisable as it is


def test_report_follows_the_nist_800_61r3_sections(conn):
    md = report.build_markdown(conn)
    headings = [line[3:] for line in md.splitlines() if line.startswith("## ")]
    assert headings == [report.section(key) for key, _ in report.SECTIONS]
    assert md.startswith("# NIST SP 800-61r3 Incident Report")
    html_text = report.build_html(conn)
    positions = [html_text.index(f'section-num">{i}</span>') for i in range(1, len(report.SECTIONS) + 1)]
    assert positions == sorted(positions)
    assert "Indicators of Compromise" in html_text and "Containment" in html_text


def test_iocs_and_response_actions_come_from_the_detections(conn):
    detections = database.get_detections(conn)
    iocs = report.indicators(detections)
    ips = {d["source_ip"] for d in detections if d["source_ip"]}
    assert {r["value"] for r in iocs if r["type"].endswith("-addr")} == ips
    actions = report.response_actions(detections)
    phases = [a["phase"] for a in actions]
    assert phases == sorted(phases, key=report.PHASES.index)
    brute = [d for d in detections if d["rule"] == "R1-brute-force"]
    if brute:
        block = next(a for a in actions if a["action"].startswith("Block the source IP at the firewall"))
        assert brute[0]["source_ip"] in block["targets"]
    assert report.response_actions([]) == [] and report.indicators([]) == []

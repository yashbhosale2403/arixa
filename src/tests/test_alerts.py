"""
Live alerts (Slack / Discord / webhook). Nothing here reaches the internet: the HTTP post is a fake.
"""
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import config  # noqa: E402
from src import ai_helper, alerts, database, evidence, parsers  # noqa: E402

KOLKATA = {"timezone": "Asia/Kolkata", "skew_seconds": 0, "year": 2026}
SLACK = "https://hooks.slack.com/services/T000/B000/secretpart123"


@pytest.fixture(autouse=True)
def temp_dirs(tmp_path, monkeypatch):
    monkeypatch.setattr(config, "OUTPUT_DIR", tmp_path / "output")
    monkeypatch.setattr(config, "EVIDENCE_DIR", tmp_path / "evidence")
    monkeypatch.setattr(config, "CUSTODY_LOG_PATH", tmp_path / "evidence" / "custody.log")
    for name in ("ARIXA_ALERT_WEBHOOK", "ARIXA_ALERT_MIN_SEVERITY", "ARIXA_PUBLIC_URL"):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setattr(ai_helper, "_read_env_file", lambda: {})      # ignore the developer's src/.env
    return tmp_path


@pytest.fixture
def posts(monkeypatch):
    sent = []
    monkeypatch.setattr(alerts, "_post", lambda url, payload: sent.append((url, payload)))
    return sent


def _detection(rule="R5-webshell", severity="CRITICAL", ip="203.0.113.77", first="2026-10-09T08:32:10Z"):
    return {"rule": rule, "severity": severity, "mitre": "T1505.003", "title": "Web shell access",
            "description": "d", "source_ip": ip, "username": None, "first_seen": first, "last_seen": first,
            "event_ids": [1]}


def _case(*detections):
    conn = database.connect(":memory:")
    line = "Oct  9 02:31:10 h sshd[1]: Failed password for root from 203.0.113.45 port 1 ssh2"
    database.replace_source(conn, "t/auth.log", [parsers.parse_line(line, "t/auth.log", KOLKATA, set())[0]], [], [])
    database.save_detections(conn, list(detections))
    return conn


def test_webhook_kind_and_safe_settings(monkeypatch):
    assert alerts.kind_of(SLACK) == "slack"
    assert alerts.kind_of("https://discord.com/api/webhooks/1/abc") == "discord"
    assert alerts.kind_of("https://example.org/hook") == "webhook"
    assert alerts.settings() == {"configured": False, "kind": None, "min_severity": "CRITICAL", "public_url": ""}
    monkeypatch.setenv("ARIXA_ALERT_WEBHOOK", SLACK)
    s = alerts.settings()
    assert s["configured"] and s["kind"] == "slack" and SLACK not in str(s)     # the URL is a secret
    monkeypatch.setenv("ARIXA_ALERT_WEBHOOK", "http://example.org/hook")       # plain http off-machine
    assert not alerts.settings()["configured"]
    monkeypatch.setenv("ARIXA_ALERT_MIN_SEVERITY", "nonsense")
    assert alerts.settings()["min_severity"] == "CRITICAL"


def test_message_shapes_for_slack_discord_and_plain_webhooks():
    dets = [_detection(ip=f"203.0.113.{i}", first=f"2026-10-09T08:{i:02d}:00Z") for i in range(12)]
    slack = alerts.build_payload(dets, "slack", "http://127.0.0.1:8000")
    assert "12 new CRITICAL detections" in slack["text"] and slack["blocks"][0]["type"] == "header"
    assert "...and 2 more" in slack["text"] and "http://127.0.0.1:8000/?live=1" in slack["text"]
    discord = alerts.build_payload(dets, "discord")
    assert len(discord["content"]) <= 2000 and discord["allowed_mentions"] == {"parse": []}
    plain = alerts.build_payload(dets[:1], "webhook")
    assert plain["alerts"][0]["source_ip"] == "203.0.113.0" and "Web shell access" in plain["text"]


def test_each_new_alert_is_sent_once(monkeypatch, posts):
    monkeypatch.setenv("ARIXA_ALERT_WEBHOOK", SLACK)
    conn = _case(_detection(), _detection(rule="R1-brute-force", severity="HIGH"))
    assert [d["rule"] for d in alerts.notify_new(conn, background=False)] == ["R5-webshell"]   # HIGH < CRITICAL
    assert len(posts) == 1 and posts[0][0] == SLACK
    assert alerts.notify_new(conn, background=False) == [] and len(posts) == 1          # not sent again
    # the same detection growing (more events, later last_seen) is still the same alert
    database.save_detections(conn, [dict(_detection(), last_seen="2026-10-09T09:00:00Z")])
    assert alerts.notify_new(conn, background=False) == []
    log = "\n".join(evidence.read_custody_log())
    assert "ALERT_SENT" in log and "secretpart123" not in log


def test_alerts_already_in_the_case_are_not_resent_when_live_starts(monkeypatch, posts):
    monkeypatch.setenv("ARIXA_ALERT_WEBHOOK", SLACK)
    conn = _case(_detection())
    alerts.baseline(conn)
    assert alerts.notify_new(conn, background=False) == [] and posts == []
    database.save_detections(conn, [_detection(), _detection(ip="198.51.100.9")])
    assert [d["source_ip"] for d in alerts.notify_new(conn, background=False)] == ["198.51.100.9"]


def test_a_failed_post_is_logged_without_the_url(monkeypatch):
    import urllib.error
    monkeypatch.setenv("ARIXA_ALERT_WEBHOOK", SLACK)

    def refuse(url, payload):
        raise urllib.error.HTTPError(url, 404, "no_service", None, None)
    monkeypatch.setattr(alerts, "_post", refuse)
    result = alerts.test()
    assert result == {"ok": False, "error": "HTTP 404 no_service", "kind": "slack"}
    log = "\n".join(evidence.read_custody_log())
    assert "ALERT_FAILED" in log and "secretpart123" not in log and "hooks.slack.com" not in log


def test_without_a_webhook_nothing_is_posted_but_alerts_are_still_tracked(posts):
    conn = _case(_detection())
    assert len(alerts.notify_new(conn, background=False)) == 1 and posts == []
    assert alerts.test()["ok"] is False


# --- what to do now --------------------------------------------------------------
def test_next_steps_fill_in_the_real_ip_and_account():
    from src import report
    steps = report.next_steps(_detection(rule="R1-brute-force", ip="198.51.100.4"))
    assert steps[0] == {"phase": "Containment",
                        "text": "Block the source IP at the firewall or with fail2ban. (IP: 198.51.100.4)"}
    taken = dict(_detection(rule="R2-successful-brute-force"), username="deploy")
    assert "(account: deploy)" in report.next_steps(taken)[0]["text"]
    assert report.next_steps(_detection(rule="R0-made-up")) == []


def test_every_rule_has_steps_to_take():
    from src import detect, report
    rules = {"R1-brute-force", "R2-successful-brute-force", "R3-web-scan", "R4-scan-then-exploit", "R5-webshell",
             "R5-sqli", "R6-lateral-movement", "R7-privilege-escalation", "R8-T1003.008", "R9-distributed-brute-force",
             "R10-web-server-shell", "R11-rare-web-request", "R12-new-login", "R12-odd-hour", "R12-new-process",
             "R13-new-outbound"}
    assert all(report.next_steps({"rule": r}) for r in rules), [r for r in rules if not report.next_steps({"rule": r})]
    assert "R13" in detect.__doc__


@pytest.mark.parametrize("kind", ["slack", "discord", "webhook"])
def test_alert_messages_say_what_to_do_now(kind):
    payload = alerts.build_payload([_detection(rule="R13-new-outbound", ip="198.51.100.23")], kind)
    text = payload.get("text") or payload.get("content")
    assert "Do now: Block the outside address at the firewall" in text and "(IP: 198.51.100.23)" in text
    if kind == "webhook":
        assert payload["alerts"][0]["next_steps"][0]["phase"] == "Containment"

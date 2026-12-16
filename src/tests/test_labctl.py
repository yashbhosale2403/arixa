"""
Tests for the lab attack whitelist (src/labctl.py).   Run with:   python -m pytest -q
No Docker is launched here: these cover only the validation that keeps anything a caller
types off the command line, plus the catalog and the argv builder.
"""
import subprocess
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from src import labctl  # noqa: E402


def test_catalog_lists_every_attack():
    cat = labctl.catalog()
    assert {a["name"] for a in cat} == set(labctl.ATTACKS)
    for a in cat:
        assert a["title"] and a["target"] and a["mitre"] and a["blurb"]
        assert a["steps"] >= 1 and a["detect"]
        assert "script" not in a               # script paths never reach the UI


def test_step_count_matches_each_script():
    # The "steps" the UI shows must equal the number of `step` calls in the script, so the
    # progress counter ("STEP 3/5") never runs past the total.
    scripts = Path(__file__).resolve().parents[2] / "lab" / "tools" / "attacks"
    for name, a in labctl.ATTACKS.items():
        text = (scripts / a["script"]).read_text(encoding="utf-8")
        calls = sum(1 for line in text.splitlines() if line.startswith("step "))
        assert calls == a["steps"], f"{name}: catalog says {a['steps']} steps, script has {calls}"


def test_every_note_the_ai_poisoning_exercise_plants_is_caught():
    # aipoison.sh picks one note per list at random; ARIXA's R14 must flag every one of them,
    # and the notes must be long enough to be hidden from the AI story.
    import re
    from src import ai_guard
    text = (Path(labctl.LAB_DIR) / "tools" / "attacks" / "aipoison.sh").read_text(encoding="utf-8")
    lists = dict(re.findall(r"^(\w+_NOTES)='([^']*)'", text, re.M))
    assert set(lists) == {"URL_NOTES", "AGENT_NOTES", "BLAME_NOTES"}
    for name, block in lists.items():
        notes = [n for n in block.splitlines() if n.strip()]
        assert len(notes) >= 3, name
        for note in notes:
            assert ai_guard.speaks_to_ai(note), f"{name}: R14 would miss {note!r}"
            assert '"' not in note, f"{name}: a double quote would break the web log line"


def test_attack_args_built_only_from_whitelist():
    args = labctl._attack_args(labctl.ATTACKS["scan"]["script"], "normal")
    # runs the whitelisted script, non-interactively, in the attacker container only
    assert args[:6] == ["compose", "-p", labctl.PROJECT, "-f", str(labctl.COMPOSE), "exec"]
    assert "-T" in args and "attacker" in args
    assert args[-1] == "/lab/attacks/scan.sh"
    assert "LEVEL=normal" in args


@pytest.mark.parametrize("name", ["", "bogus", "scan; whoami", "../attack", "rm -rf /"])
def test_unknown_attack_name_is_rejected(name):
    with pytest.raises(ValueError):
        labctl.start_attack(name, "normal")


@pytest.mark.parametrize("level", ["", "evil", "normal; id", "LOW"])
def test_unknown_level_is_rejected(level):
    with pytest.raises(ValueError):
        labctl.start_attack("scan", level)


def test_every_whitelisted_script_exists_and_is_shell():
    base = Path(labctl.LAB_DIR) / "tools" / "attacks"
    for name, spec in labctl.ATTACKS.items():
        f = base / spec["script"]
        assert f.is_file(), f"{name}: {f} missing"
        assert f.read_text(encoding="utf-8").startswith("#!/bin/sh"), name


# ------------------------------------------------------------------ traffic speed slider
@pytest.mark.parametrize("value", [None, "", "fast", 3, 0, -1, 100, "1; rm -rf /", "2 && id", float("nan")])
def test_unknown_speed_is_rejected_before_docker_runs(value, monkeypatch):
    called = []
    monkeypatch.setattr(labctl, "_docker_quick", lambda *a, **k: called.append(a))
    with pytest.raises(ValueError):
        labctl.set_speed(value)
    assert not called


@pytest.mark.parametrize("value", [0.25, "0.5", 1, "2", 16])
def test_speed_goes_through_stdin_never_the_command_line(value, monkeypatch):
    seen = {}

    def fake(args, stdin=None):
        seen.update(args=args, stdin=stdin)
        return subprocess.CompletedProcess(args, 0, "", "")

    monkeypatch.setattr(labctl, "_docker_quick", fake)
    monkeypatch.setitem(labctl._job, "running", False)
    v = labctl.set_speed(value)
    assert v == float(value)
    assert seen["args"] == labctl._speed_args("write")
    assert seen["args"][-3:] == ["normal-traffic", "tee", labctl.SPEED_FILE]
    assert seen["stdin"] == f"{float(value):g}\n"
    assert labctl.speed() == float(value)


def test_speed_reports_a_stopped_lab_clearly(monkeypatch):
    monkeypatch.setattr(labctl, "_docker_quick",
                        lambda args, stdin=None: subprocess.CompletedProcess(args, 1, "", "service not running"))
    monkeypatch.setitem(labctl._job, "running", False)
    with pytest.raises(RuntimeError, match="not running"):
        labctl.set_speed(2)


def test_speed_read_from_the_container_and_defaults_to_normal(monkeypatch):
    replies = iter([subprocess.CompletedProcess([], 1, "", "cat: /tmp/arixa_speed: No such file or directory"),
                    subprocess.CompletedProcess([], 0, "4\n", "")])
    monkeypatch.setattr(labctl, "_docker_quick", lambda args, stdin=None: next(replies))
    monkeypatch.setattr(labctl, "_speed", {"value": None, "checked": 0.0})
    assert labctl.speed() == 1.0                      # never set: usual pace
    monkeypatch.setattr(labctl, "_speed", {"value": None, "checked": 0.0})
    assert labctl.speed() == 4.0


# ------------------------------------------------------------------ attacker image out of date
def _wait_attack():
    import time
    for _ in range(200):
        if not labctl._attack["running"]:
            return labctl.attack()
        time.sleep(0.01)
    raise AssertionError("attack thread did not finish")


def test_missing_script_rebuilds_the_attacker_once_then_runs(monkeypatch):
    calls = []
    missing = ('OCI runtime exec failed: exec failed: unable to start container process: exec: '
               '"/lab/attacks/aipoison.sh": stat /lab/attacks/aipoison.sh: no such file or directory')

    def fake_run(args, timeout, on_line=None, url=None):
        calls.append(args)
        if len(calls) == 1:
            on_line(missing)
            return 127
        if args == labctl.ACTIONS["rebuild-attacker"]:
            return 0
        for line in ("STEP 1/4 x", "STEP 4/4 y", "DONE ai log poisoning finished"):
            on_line(line)
        return 0

    monkeypatch.setattr(labctl, "_run", fake_run)
    monkeypatch.setattr(labctl, "_attack", dict(labctl._ATTACK_BLANK))
    labctl.start_attack("aipoison", "normal")
    at = _wait_attack()
    assert calls[1] == labctl.ACTIONS["rebuild-attacker"]
    assert "--no-deps" in calls[1] and calls[1][-1] == "attacker"     # the servers are left alone
    assert calls[2][-1] == "/lab/attacks/aipoison.sh" and len(calls) == 3
    assert at["label"] == "finished" and not at["error"]


def test_a_failed_run_reports_why_instead_of_not_flagged(monkeypatch):
    def fake_run(args, timeout, on_line=None, url=None):
        on_line("ssh: connect to host bastion port 22: Connection refused")
        return 255

    monkeypatch.setattr(labctl, "_run", fake_run)
    monkeypatch.setattr(labctl, "_attack", dict(labctl._ATTACK_BLANK))
    labctl.start_attack("bruteforce", "normal")
    at = _wait_attack()
    assert "exit code 255" in at["error"]

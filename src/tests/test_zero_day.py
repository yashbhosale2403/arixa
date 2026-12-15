"""
Behaviour rules R10-R13: an exploit nobody has a signature for is still caught by what follows it.
Each test also checks the quiet case, so normal activity does not raise these alerts.
"""
import sys
from datetime import datetime, timedelta
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from src import database, detect, parsers  # noqa: E402

LONDON = {"timezone": "UTC", "skew_seconds": 0, "year": 2026}
T0 = datetime(2026, 12, 15, 9, 0, 0)


def _syslog(t, host, text):
    return f"{t:%b} {t.day:2d} {t:%H:%M:%S} {host} {text}"


def _access(t, ip, method, path, status=200, size=20):
    return f'{ip} - - [{t:%d/%b/%Y:%H:%M:%S} +0000] "{method} {path} HTTP/1.1" {status} {size} "-" "Mozilla/5.0"'


def _exec(t, host, comm, user, exe=None):
    uid = {"root": 0, "www-data": 33}.get(user, 1000)
    return _syslog(t, host, f'audisp-syslog: type=SYSCALL msg=audit(1.0:1): arch=c000003e syscall=59 success=yes '
                            f'exit=0 ppid=812 pid=900 auid=4294967295 uid={uid} comm="{comm}" '
                            f'exe="{exe or "/usr/bin/" + comm}" key="exec" SYSCALL=execve UID="{user}"')


def _out(t, host, dst, port=4444):
    return _syslog(t, host, f"kernel: [ 12.5] [UFW AUDIT] IN= OUT=eth0 SRC=203.0.113.10 DST={dst} LEN=60 "
                            f"TTL=64 DF PROTO=TCP SPT=40000 DPT={port} WINDOW=64240 SYN URGP=0")


def _case(files: dict):
    conn = database.connect(":memory:")
    for name, lines in files.items():
        events = [parsers.parse_line(l, name, LONDON, set())[0] for l in lines]
        assert all(events), [l for l, e in zip(lines, events) if not e]
        database.replace_source(conn, name, events, [], [])
    return conn, detect.run_detections(conn)


def _rules(dets):
    return {d["rule"] for d in dets}


def _browsing(n=250, start=T0):
    """n ordinary page views from many visitors (the web server's baseline)."""
    pages = ["/", "/products", "/about", "/products/12", "/products/40"]
    return [_access(start + timedelta(seconds=i), f"192.168.1.{i % 200 + 2}", "GET", pages[i % 5])
            for i in range(n)]


# --- parsing -----------------------------------------------------------------
def test_auditd_and_firewall_lines_are_understood():
    d = parsers.details_from_raw(parsers.AUTH, _exec(T0, "web01", "sh", "www-data", "/usr/bin/dash"))
    assert d["kind"] == "process" and d["program"] == "dash" and d["user"] == "www-data"
    d = parsers.details_from_raw(parsers.AUTH, _out(T0, "web01", "198.51.100.7"))
    assert d["kind"] == "net_out" and d["dst"] == "198.51.100.7" and d["port"] == "4444"
    inbound = _syslog(T0, "web01", "kernel: [UFW BLOCK] IN=eth0 OUT= SRC=198.51.100.7 DST=203.0.113.10 "
                                   "LEN=40 PROTO=TCP SPT=5 DPT=22")
    assert parsers.details_from_raw(parsers.AUTH, inbound)["kind"] == "net_in"


def test_windows_parent_process_and_outbound_connection():
    proc = ('{"EventID":4688,"TimeCreated":"2026-12-15T09:00:00Z","Computer":"IIS01",'
            '"SubjectUserName":"IIS01$","NewProcessName":"C:\\\\Windows\\\\System32\\\\cmd.exe",'
            '"ParentProcessName":"C:\\\\Windows\\\\System32\\\\inetsrv\\\\w3wp.exe","CommandLine":"cmd.exe /c whoami"}')
    d = parsers.details_from_raw(parsers.WINEVT, proc)
    assert d["parent"] == "w3wp.exe" and d["program"] == "cmd.exe" and d["severity"] == "WARN"
    conn = ('{"EventID":5156,"TimeCreated":"2026-12-15T09:00:05Z","Computer":"IIS01","Direction":"%%14593",'
            '"SourceAddress":"10.0.0.5","DestAddress":"198.51.100.9","DestPort":"443",'
            '"Application":"\\\\device\\\\harddiskvolume2\\\\windows\\\\system32\\\\cmd.exe"}')
    d = parsers.details_from_raw(parsers.WINEVT, conn)
    assert d["kind"] == "net_out" and d["dst"] == "198.51.100.9" and d["program"] == "cmd.exe"


# --- R10 ---------------------------------------------------------------------
def test_web_server_running_a_shell_is_critical():
    _, dets = _case({"web01/syslog": [_exec(T0, "web01", "sh", "www-data", "/usr/bin/dash"),
                                      _exec(T0, "web01", "curl", "www-data")]})
    r10 = [d for d in dets if d["rule"] == "R10-web-server-shell"]
    assert len(r10) == 1 and r10[0]["severity"] == "CRITICAL" and len(r10[0]["event_ids"]) == 2
    assert "dash" in r10[0]["description"] and "curl" in r10[0]["description"]


def test_root_or_users_running_shells_is_not_r10():
    _, dets = _case({"web01/syslog": [_exec(T0, "web01", "sh", "root"), _exec(T0, "web01", "bash", "alice"),
                                      _exec(T0, "web01", "logrotate", "www-data")]})
    assert "R10-web-server-shell" not in _rules(dets)


# --- R11 ---------------------------------------------------------------------
def test_never_seen_post_after_the_baseline_is_flagged():
    later = T0 + timedelta(minutes=10)
    lines = _browsing() + [_access(later, "203.0.113.77", "POST", "/api/v2/report/render_qxz")]
    _, dets = _case({"web01/access.log": lines})
    r11 = [d for d in dets if d["rule"] == "R11-rare-web-request"]
    assert len(r11) == 1 and r11[0]["severity"] == "WARN" and r11[0]["source_ip"] == "203.0.113.77"


def test_r11_stays_quiet_for_shared_paths_ids_gets_and_the_baseline():
    later = T0 + timedelta(minutes=10)
    lines = ([_access(T0, "203.0.113.5", "POST", "/early-unique")]            # inside the baseline
             + _browsing()
             + [_access(later, "10.0.0.1", "POST", "/api/cart"),            # two clients use it
                _access(later, "10.0.0.2", "POST", "/api/cart"),
                _access(later, "10.0.0.3", "POST", "/products/9999"),       # same shape as /products/12
                _access(later, "10.0.0.4", "GET", "/rare-but-small-get"),  # a plain small GET
                _access(later, "10.0.0.5", "POST", "/login", status=401)])  # not a success
    _, dets = _case({"web01/access.log": lines})
    assert "R11-rare-web-request" not in _rules(dets)


def test_a_huge_answer_to_a_unique_get_counts_and_a_scanner_makes_it_high():
    later = T0 + timedelta(minutes=10)
    scan = [_access(later + timedelta(seconds=i), "203.0.113.9", "GET", f"/probe{i}", 404) for i in range(12)]
    lines = _browsing() + scan + [_access(later + timedelta(seconds=20), "203.0.113.9", "GET", "/backup/site",
                                          200, 5_000_000)]
    _, dets = _case({"web01/access.log": lines})
    r11 = [d for d in dets if d["rule"] == "R11-rare-web-request"]
    assert len(r11) == 1 and r11[0]["severity"] == "HIGH"


# --- R12 ---------------------------------------------------------------------
def _logins(user, n, ip="10.0.0.20", host="bastion", start=T0, gap=60):
    return [_syslog(start + timedelta(seconds=i * gap), host,
                    f"sshd[1]: Accepted password for {user} from {ip} port 1 ssh2") for i in range(n)]


def test_first_login_of_an_account_after_a_stable_baseline():
    lines = _logins("admin", 40) + _logins("deploy", 1, ip="10.0.0.99", start=T0 + timedelta(hours=1))
    _, dets = _case({"bastion/auth.log": lines})
    new = [d for d in dets if d["rule"] == "R12-new-login"]
    assert len(new) == 1 and new[0]["username"] == "deploy"


def test_no_first_login_alert_while_the_baseline_is_still_forming():
    users = ["alice", "bob", "carol", "dave"]
    lines = [_syslog(T0 + timedelta(seconds=i * 30), "app01",
                     f"sshd[1]: Accepted password for {users[i % 4]} from 10.0.0.{i % 4 + 2} port 1 ssh2")
             for i in range(60)]
    _, dets = _case({"app01/auth.log": lines})
    assert "R12-new-login" not in _rules(dets)


def test_login_at_an_hour_never_used_before():
    day = [_syslog(T0 + timedelta(days=i), "bastion",
                   f"sshd[1]: Accepted password for alice from 10.0.0.5 port 1 ssh2") for i in range(12)]
    night = _syslog(T0 + timedelta(days=12, hours=-6), "bastion",
                    "sshd[1]: Accepted password for alice from 10.0.0.5 port 1 ssh2")      # 03:00
    near = _syslog(T0 + timedelta(days=13, minutes=55), "bastion",
                   "sshd[1]: Accepted password for alice from 10.0.0.5 port 1 ssh2")       # 09:55, usual
    _, dets = _case({"bastion/auth.log": day + [night, near]})
    odd = [d for d in dets if d["rule"] == "R12-odd-hour"]
    assert len(odd) == 1 and "03:xx" in odd[0]["description"]


def test_new_process_pair_after_a_stable_baseline():
    lines = [_exec(T0 + timedelta(minutes=i), "db01", "logrotate", "root") for i in range(35)]
    lines.append(_exec(T0 + timedelta(minutes=40), "db01", "nc", "root"))
    _, dets = _case({"db01/syslog": lines})
    new = [d for d in dets if d["rule"] == "R12-new-process"]
    assert len(new) == 1 and "nc" in new[0]["description"]


# --- R13 ---------------------------------------------------------------------
def test_new_outbound_connection_soon_after_an_alert():
    t = T0 + timedelta(minutes=10)
    lines = [_out(T0, "web01", "192.0.2.80", 443),                  # the usual package mirror
             _exec(t, "web01", "sh", "www-data", "/usr/bin/dash"),  # R10 fires here (CRITICAL)
             _out(t + timedelta(seconds=5), "web01", "198.51.100.23"),
             _out(t + timedelta(seconds=6), "web01", "192.0.2.80", 443),     # known: not new
             _out(t + timedelta(seconds=7), "web01", "10.20.0.12", 5432)]    # internal: not "outside"
    _, dets = _case({"web01/syslog": lines})
    r13 = [d for d in dets if d["rule"] == "R13-new-outbound"]
    assert len(r13) == 1 and r13[0]["source_ip"] == "198.51.100.23" and "port 4444" in r13[0]["description"]


def test_new_outbound_without_an_alert_or_too_late_is_quiet():
    t = T0 + timedelta(minutes=10)
    lines = [_out(T0, "web01", "198.51.100.40"),                        # new, but nothing happened before
             _exec(t, "web01", "sh", "www-data", "/usr/bin/dash"),
             _out(t + timedelta(minutes=30), "web01", "198.51.100.41")]  # new, but 30 min later
    _, dets = _case({"web01/syslog": lines})
    assert "R13-new-outbound" not in _rules(dets)


# --- the whole zero-day story --------------------------------------------------
def test_zero_day_chain_is_caught_without_any_signature():
    t = T0 + timedelta(minutes=10)
    web = _browsing() + [_access(t, "203.0.113.150", "POST", "/api/v2/pdf/build_abcdef")]
    sys_lines = [_out(T0, "web01", "192.0.2.80", 443),
                 _exec(t + timedelta(seconds=1), "web01", "sh", "www-data", "/usr/bin/dash"),
                 _exec(t + timedelta(seconds=1), "web01", "curl", "www-data"),
                 _exec(t + timedelta(seconds=2), "web01", "python3", "www-data", "/usr/bin/python3.11"),
                 _out(t + timedelta(seconds=4), "web01", "198.51.100.66", 9001)]
    _, dets = _case({"web01/access.log": web, "web01/syslog": sys_lines})
    rules = _rules(dets)
    assert {"R11-rare-web-request", "R10-web-server-shell", "R13-new-outbound"} <= rules
    assert not any(r.startswith("R5-") for r in rules)          # no signature matched anything


# --- attack map ----------------------------------------------------------------
def test_web_shell_and_what_it_ran_are_one_connected_chain():
    """web01's access log and its process log are the same machine: one node, one chain."""
    from src import attack_map
    shell = [_access(T0 + timedelta(seconds=i), "203.0.113.161", "GET", f"/images/avatar.php?cmd={c}")
             for i, c in enumerate(["id", "uname", "hostname"])]
    conn, dets = _case({"web01/access.log": shell,
                        "web01/syslog": [_exec(T0, "web01", "sh", "www-data", "/usr/bin/dash"),
                                         _exec(T0, "web01", "id", "www-data")]})
    g = attack_map.attack_graph_data(conn, dets)
    hosts = [n for n in g["nodes"] if n["kind"] == "host"]
    assert len(hosts) == 1 and hosts[0]["label"].endswith("web01")
    edges = {(e["from"].split(":")[0], e["to"].split(":")[0]) for e in g["edges"]}
    assert edges == {("ip", "host"), ("host", "shell"), ("shell", "exec")}

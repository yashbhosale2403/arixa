import copy
import io
import json
import os
import re
import stat
import time
from datetime import datetime, timedelta, timezone
from functools import wraps
from pathlib import Path

from django.contrib.auth import authenticate, login, logout
from django.http import HttpResponse, JsonResponse
from django.shortcuts import redirect, render
from django.utils.http import url_has_allowed_host_and_scheme
from django.views.decorators.http import require_POST
from django.views.decorators.csrf import csrf_exempt

from . import firebase_auth
from .context_processors import asset_version

import config
from src import (
    ai_helper,
    attack_map,
    clockcheck,
    database,
    detect,
    evidence,
    exports,
    labctl,
    local_ai,
    live,
    normalize,
    parsers,
    pipeline,
    report,
    seal,
    validate,
)

SEVERITIES = ["CRITICAL", "HIGH", "WARN", "INFO"]
TIMEZONES = [
    "UTC", "Asia/Kolkata", "America/New_York", "America/Chicago",
    "America/Los_Angeles", "Europe/London", "Europe/Berlin",
    "Asia/Singapore", "Asia/Tokyo", "Australia/Sydney"
]

DEMO_ANALYSTS = {
    "admin": {
        "password": "admin",
        "role": "Forensics Administrator",
        "clearance": "Level 4 (SecOps Lead)",
        "name": "Sarah Miller, GCFA",
        "icon": "🛡️",
    },
    "demo": {
        "password": "admin",
        "role": "Field Investigator",
        "clearance": "Level 2 (Read/Verify)",
        "name": "DFIR Evaluator",
        "icon": "🔍",
    },
}


RETIRED_DEMO_USERS = ("analyst",)


def _ensure_demo_users():
    try:
        from django.contrib.auth.models import User
        User.objects.filter(username__in=RETIRED_DEMO_USERS).delete()   # admin/admin is the demo
        for uname, info in DEMO_ANALYSTS.items():
            user = User.objects.filter(username=uname).first()
            if not user:
                user = User.objects.create_user(username=uname, password=info["password"])
            elif not user.check_password(info["password"]):
                # Only when it really differs: a new hash (even of the same password) ends every
                # other open session for this account, so signing in on one browser would log
                # out all the others.
                user.set_password(info["password"])
            parts = info["name"].split()
            user.first_name = parts[0]
            user.last_name = " ".join(parts[1:])
            if uname == "admin":
                user.is_staff = True
                user.is_superuser = True
            user.save()
    except Exception:
        pass


def _get_client_ip(request):
    x_forwarded_for = request.META.get("HTTP_X_FORWARDED_FOR")
    if x_forwarded_for:
        return x_forwarded_for.split(",")[0].strip()
    return request.META.get("REMOTE_ADDR", "127.0.0.1")


def analyst_required(view_func):
    @wraps(view_func)
    def _wrapped(request, *args, **kwargs):
        if not request.user.is_authenticated and not request.session.get("analyst_logged_in"):
            if request.headers.get("x-requested-with") == "XMLHttpRequest" or request.path.startswith("/api/"):
                return JsonResponse({"error": "Authentication required. Please log in to ARIXA console.", "redirect": "/login/"}, status=401)
            return redirect(f"/login/?next={request.get_full_path()}")
        return view_func(request, *args, **kwargs)
    return _wrapped


SEV_COLOR = {"CRITICAL": "#EF4444", "HIGH": "#F97316", "WARN": "#EAB308", "INFO": "#64748B"}
GRAPH_PALETTE = {
    "attacker": "#B91C1C", "internal": "#B45309", "host": "#1D4ED8", "shell": "#7C3AED",
    "account": "#0F766E", "privileged": "#BE185D", "impact": "#B45309", "sev": SEV_COLOR,
    "border": "#334155",
    "text": "#94A3B8",
}


def _clock_context(conn, stats) -> dict:
    """The Clock check panel and the "order not proven" list for the Timeline tab."""
    if not stats.get("events", 0):
        return {"clock_status": [], "order_flags": {"pairs": [], "count": 0}, "clock_unchecked": 0}
    status, flags = _clock_overview(conn)
    for s in status:
        s["name"] = s["host"] or s["source"].replace("\\", "/").rsplit("/", 1)[-1]
        s["file"] = s["source"].replace("\\", "/").rsplit("/", 1)[-1]
        s["error_min"] = None if s["error"] is None else round(abs(s["error"]) / 60, 1)   # "fast"/"slow" gives the sign
    return {"clock_status": status, "clock_unchecked": sum(1 for s in status if not s["checked"]),
            "order_flags": {"pairs": flags["pairs"][:8], "count": flags["count"]}}


CLOCK_REUSE_SECONDS = 20
_clock_cache = {"settings": None, "events": None, "at": 0.0, "value": []}


def _streaming_now() -> bool:
    """True while a live server has sent lines in the last 30 seconds."""
    return any(s.get("seconds_since_last") is not None and s["seconds_since_last"] < 30
               for s in live.status()["sources"])


def _clock_findings(conn) -> list:
    """Clock check: each source's clock error as the logs themselves show it (src/clockcheck.py).
    It reads every event, so the result is kept: it is reused while the events are unchanged, and
    while logs stream in it is worked out again at most every CLOCK_REUSE_SECONDS. A change to the
    clock settings (an applied fix) always gets a fresh answer."""
    try:
        settings_now = pipeline.load_source_settings()
        events_now = (str(config.DB_PATH),
                      *conn.execute("SELECT COUNT(*), COALESCE(MAX(id), 0) FROM timeline_events").fetchone())
        # only the clock fields matter: the newest evidence file changes with every sealed live segment
        clock_settings = {k: {f: v.get(f) for f in ("timezone", "skew_seconds", "year", "host")}
                          for k, v in settings_now.items() if isinstance(v, dict)}
        same_settings = _clock_cache["settings"] == clock_settings
        fresh = time.time() < _clock_cache.get("fresh_until", 0)   # a lab clock was just changed
        if same_settings and (_clock_cache["events"] == events_now
                              or (not fresh and time.time() - _clock_cache["at"] < CLOCK_REUSE_SECONDS
                                  and _clock_cache["events"][0] == events_now[0] and _streaming_now())):
            return copy.deepcopy(_clock_cache["value"])
        value = clockcheck.check(conn, settings_now)
        _clock_cache.update(settings=clock_settings, events=events_now, at=time.time(),
                            value=copy.deepcopy(value))
        return value
    except Exception:
        return []


_order_cache = {"key": None, "value": ([], {"pairs": [], "count": 0, "events": {}, "steps": {}})}


def _clock_overview(conn):
    """(every server's clock status, the attack events whose order the clocks cannot prove).
    Kept while the events, the detections and the clock settings are unchanged."""
    empty = ([], {"pairs": [], "count": 0, "events": {}, "steps": {}})
    try:
        findings = _clock_findings(conn)
        settings_now = pipeline.load_source_settings()
        key = (str(config.DB_PATH),
               tuple(conn.execute("SELECT COUNT(*), COALESCE(MAX(id), 0) FROM timeline_events").fetchone()),
               tuple(conn.execute("SELECT COUNT(*), COALESCE(MAX(id), 0), COALESCE(MAX(last_seen), '') "
                                  "FROM detections").fetchone()),
               json.dumps(findings, sort_keys=True, default=str),
               json.dumps({k: (v.get("skew_seconds"), v.get("host")) for k, v in settings_now.items()
                           if isinstance(v, dict)}, sort_keys=True))
        if _order_cache["key"] == key:
            return copy.deepcopy(_order_cache["value"])
        status = clockcheck.server_status(conn, settings_now, findings)
        flags = clockcheck.order_flags(conn, status)
        _order_cache.update(key=key, value=copy.deepcopy((status, flags)))
        return status, flags
    except Exception:
        return empty


# ---------------------------------------------------------------------------
# Extra timeline filters: event type, HTTP status class, ATT&CK tactic, detection rule, time window
# ---------------------------------------------------------------------------
EVENT_TYPES = [
    ("login_failed", "Login failed"),
    ("login_ok", "Login succeeded"),
    ("sudo", "Sudo / admin command"),
    ("session", "Session opened / closed"),
    ("web", "Web request"),
    ("web_attack", "Web attack pattern"),
    ("process", "Windows process start"),
    ("account", "Account / audit change"),
    ("system", "System / other"),
]
HTTP_CLASSES = ["2xx", "3xx", "4xx", "5xx"]
_HTTP_RE = re.compile(r"^HTTP (\d)\d\d ")


def event_type(summary: str) -> str:
    """Sort an event into one of EVENT_TYPES from the summary line the parser wrote."""
    s = summary or ""
    if s.startswith(("SSH login failed", "SSH attempt with unknown user", "Windows logon failed")):
        return "login_failed"
    if s.startswith(("SSH login succeeded", "Windows logon succeeded")):
        return "login_ok"
    if s.startswith(("Privileged command (sudo)", "Special (admin) privileges")):
        return "sudo"
    if s.startswith(("Session opened", "Session closed", "SSH session ended", "Windows logoff", "Windows logon for")):
        return "session"
    if s.startswith("HTTP "):
        return "web_attack" if "[looks like" in s else "web"
    if s.startswith("Process started"):
        return "process"
    if s.startswith(("Windows account", "Security audit log cleared")):
        return "account"
    return "system"


def http_class(summary: str) -> str:
    m = _HTTP_RE.match(summary or "")
    return f"{m.group(1)}xx" if m else ""


def _filter_options(detections):
    """The ATT&CK tactics and detection rules this case actually has, for the sidebar selects."""
    tactics = [name for _tid, name, _m in attack_map.TACTICS
               if any(name in attack_map.TECHNIQUE_TACTICS.get(d.get("mitre"), []) for d in detections)]
    rules = {}
    for d in detections:
        rules.setdefault(d["rule"], d.get("title") or d["rule"])
    return tactics, sorted(rules.items())


RECENT_MAX = 20     # the start page shows 3 of each list and "Show more" for the rest
_HASH_PREFIX = re.compile(r"^(?:[0-9a-f]{12}_)?(?:evidence__[0-9a-f]{12}_)?")


def _short_label(label):
    """A readable name for an evidence file: 'evidence/<hash>_evidence__<hash>_live__web01__access.log'
    becomes 'web01 / access.log'. The full name stays in the tooltip."""
    name = label.rsplit("/", 1)[-1]
    name = _HASH_PREFIX.sub("", name)
    if name.startswith("live__"):
        name = name[len("live__"):]
    return name.replace("__", " / ") or label


def _live_unsealed(checks) -> bool:
    """Live logs are arriving but none is sealed into evidence yet (the first ~30 s of a live case)."""
    if checks:
        return False
    try:
        return bool(live.status()["sources"])
    except Exception:                      # noqa: BLE001 - a status badge must never break the page
        return False


# What each detection rule looks for: one line each. Shown on every alert and in the "Rules info" table.
RULES_INFO = [
    {"id": "R1", "what": "SSH brute force: many failed logins from one IP", "mitre": "T1110"},
    {"id": "R2", "what": "Brute force followed by a successful login", "mitre": "T1078"},
    {"id": "R3", "what": "Web scan: a burst of 404 responses", "mitre": "T1595"},
    {"id": "R4", "what": "Scan, then a 200 on an unusual path", "mitre": "T1190"},
    {"id": "R5", "what": "Web attack signature: web shell, Log4Shell, SQL injection, traversal, command injection, XSS",
     "mitre": "T1190, T1505.003"},
    {"id": "R6", "what": "Lateral movement: login on a second host after a break-in", "mitre": "T1021.004"},
    {"id": "R7", "what": "Privilege escalation: sudo soon after a suspicious login", "mitre": "T1548"},
    {"id": "R8", "what": "Risky commands and Windows security events", "mitre": "per command"},
    {"id": "R9", "what": "Distributed brute force and password spray", "mitre": "T1110"},
    {"id": "R10", "what": "Zero-day: web server starts a shell or download tool", "mitre": "T1059", "kind": "zero"},
    {"id": "R11", "what": "Zero-day: rare web request with a write or huge reply", "mitre": "T1190", "kind": "zero"},
    {"id": "R12", "what": "Zero-day: first login, odd-hour login, new process", "mitre": "T1078, T1059", "kind": "zero"},
    {"id": "R13", "what": "Zero-day: new outbound connection after an alert", "mitre": "T1071", "kind": "zero"},
    {"id": "R14", "what": "AI log poisoning: text aimed at an AI analyst planted in a log line", "mitre": "T1698",
     "kind": "ai"},
]
_RULE_WHAT = {r["id"]: r["what"] for r in RULES_INFO}


def _add_rule_info(d: dict) -> dict:
    """'R14-planted-ai-text' -> rule_no 'R14' and the rule's one-line description."""
    m = re.match(r"R\d+", d.get("rule") or "")
    d["rule_no"] = m.group(0) if m else ""
    d["rule_what"] = _RULE_WHAT.get(d["rule_no"], "")
    return d


def _get_case_context(conn, request=None):
    stats = database.stats(conn)
    detections = database.get_detections(conn)
    for d in detections:                  # what to do now, and which rule raised it, shown on each alert
        d["next_steps"] = report.next_steps(d)
        _add_rule_info(d)
    checks = evidence.verify(log=False)   # status only: a page view must not add custody lines
    all_ok = all(c["status"] == "OK" for c in checks)   # an empty case is "no evidence yet", not tampered

    crit_high = sum(1 for d in detections if d.get("severity") in ("CRITICAL", "HIGH"))
    all_ips = database.distinct_values(conn, "source_ip")
    all_users = database.distinct_values(conn, "username")
    all_sources = database.distinct_values(conn, "source_file")
    filter_tactics, filter_rules = _filter_options(detections)

    selected_tz = "UTC"
    if request and hasattr(request, "session"):
        selected_tz = request.session.get("selected_tz") or "UTC"

    analyst_username = "analyst"
    analyst_name = "Alex Chen, CISSP"
    analyst_role = "Lead Incident Responder"
    analyst_clearance = "Level 3 (Full DFIR)"
    if request and hasattr(request, "session"):
        analyst_username = request.session.get("analyst_username") or (request.user.username if request.user.is_authenticated else "analyst")
        analyst_name = request.session.get("analyst_name") or DEMO_ANALYSTS.get(analyst_username, {}).get("name", analyst_username)
        analyst_role = request.session.get("analyst_role") or DEMO_ANALYSTS.get(analyst_username, {}).get("role", "Incident Responder")
        analyst_clearance = request.session.get("analyst_clearance") or DEMO_ANALYSTS.get(analyst_username, {}).get("clearance", "Level 3")

    ai_enabled, ai_msg = ai_helper.status()
    kc = attack_map.kill_chain(detections)
    dot = attack_map.attack_graph_dot(conn, detections, GRAPH_PALETTE)
    manifest = evidence.load_manifest()
    status_map = {c["evidence_file"]: c["status"] for c in checks}
    actual_map = {c["evidence_file"]: c.get("actual_sha256") for c in checks}

    manifest_rows = []
    for m in manifest:
        manifest_rows.append({
            "status": status_map.get(m["evidence_file"], "?"),
            "source_label": m.get("source_label"),
            "sha256": m.get("sha256"),
            "actual_sha256": actual_map.get(m["evidence_file"]),
            "size_bytes": m.get("size_bytes"),
            "ingested_utc": m.get("ingested_utc"),
            "evidence_file": m.get("evidence_file"),
        })

    custody_lines = evidence.read_custody_log()[-300:]
    custody_entries = []
    actions = set()
    for line in reversed(custody_lines):
        parts = line.split(" | ", 2)
        if len(parts) == 3:
            custody_entries.append({
                "time": parts[0],
                "action": parts[1],
                "details": parts[2]
            })
            actions.add(parts[1])

    gaps = database.get_gaps(conn)
    source_notes = database.get_source_notes(conn)

    # Validation and benchmarks
    scorecard = None
    try:
        scorecard = validate.run_isolated()   # own process: never moves this server's case paths
    except Exception as e:
        scorecard = {"error": str(e), "scenarios": []}

    clock_views = None
    try:
        clock_views = validate.clock_comparison().get("views", {})
    except Exception:
        clock_views = {}

    timing_info = None
    if config.TIMING_PATH.exists():
        try:
            timing_info = json.loads(config.TIMING_PATH.read_text(encoding="utf-8"))
        except Exception:
            pass

    ai_summary = None
    if config.AI_SUMMARY_PATH.exists():
        try:
            ai_summary = json.loads(config.AI_SUMMARY_PATH.read_text(encoding="utf-8"))
        except Exception:
            pass

    return {
        "stats": stats,
        "detections": detections,
        "checks": checks,
        "all_ok": all_ok,
        "tampered_count": sum(1 for c in checks if c["status"] != "OK"),
        "live_unsealed": _live_unsealed(checks),
        "seal_seconds": live.SEGMENT_SECONDS,
        "crit_high_count": crit_high,
        "all_ips": all_ips,
        "all_users": all_users,
        "all_sources": all_sources,
        "filter_tactics": filter_tactics,
        "filter_rules": filter_rules,
        "event_types": EVENT_TYPES,
        "http_classes": HTTP_CLASSES,
        "tactic_techniques": {name: sorted(t for t, ts in attack_map.TECHNIQUE_TACTICS.items() if name in ts)
                              for name in filter_tactics},
        "timezones": TIMEZONES,
        "ai_enabled": ai_enabled,
        "ai_msg": ai_msg,
        "ai_state": _ai_state(request) if request else None,
        "ai_summary": ai_summary,
        "kill_chain": kc,
        "attack_graph_dot": dot,
        "manifest": _manifest_page(manifest_rows),
        "manifest_total": len(manifest_rows),
        "custody": custody_entries,
        "custody_actions": sorted(list(actions)),
        "gaps": gaps,
        "source_notes": source_notes,
        "rules_info": RULES_INFO,
        "scorecard": scorecard,
        "clock_views": clock_views,
        "clock_findings": _clock_findings(conn) if stats.get("events", 0) else [],
        **_clock_context(conn, stats),
        "signing_key": seal.key_info(),
        "timing_info": timing_info,
        "utc_now": evidence.now_utc_iso(),
        "has_data": stats.get("events", 0) > 0,
        "selected_tz": selected_tz,
        "analyst_username": analyst_username,
        "analyst_name": analyst_name,
        "analyst_role": analyst_role,
        "analyst_clearance": analyst_clearance,
    }


def login_view(request):
    next_url = request.GET.get("next") or request.POST.get("next") or "/start/"
    if request.user.is_authenticated or request.session.get("analyst_logged_in"):
        return redirect(next_url)

    error = None
    if request.method == "POST" and not firebase_auth.demo_login_enabled():
        error = "Password sign-in is switched off on this server. Use Firebase sign-in."
    elif request.method == "POST":
        username = request.POST.get("username", "").strip()
        password = request.POST.get("password", "").strip()

        if not username or not password:
            error = "Investigator ID and Access Key are both required."
        else:
            _ensure_demo_users()
            user = authenticate(request, username=username, password=password)
            accepted_passwords = {"admin", "admin123", "arixa2026", "demo"}
            if user is None and username in DEMO_ANALYSTS and (password in accepted_passwords or password == DEMO_ANALYSTS[username]["password"]):
                from django.contrib.auth.models import User
                user = User.objects.filter(username=username).first()
                # An accepted demo alias signs in as is; the stored password is left alone so
                # other open sessions for this account stay signed in.

            if user is not None:
                login(request, user, backend="django.contrib.auth.backends.ModelBackend")
                analyst_info = DEMO_ANALYSTS.get(username, {
                    "role": "Forensic Investigator",
                    "clearance": "Level 3 (Standard DFIR)",
                    "name": user.get_full_name() or username,
                })
                request.session["analyst_logged_in"] = True
                request.session["analyst_username"] = username
                request.session["analyst_name"] = analyst_info["name"]
                request.session["analyst_role"] = analyst_info["role"]
                request.session["analyst_clearance"] = analyst_info["clearance"]

                # Log to Chain of Custody
                client_ip = _get_client_ip(request)
                evidence.log_custody(
                    "ANALYST_AUTHENTICATED",
                    {
                        "username": username,
                        "role": analyst_info["role"],
                        "clearance": analyst_info["clearance"],
                        "ip": client_ip,
                        "status": "AUTHORIZED_SESSION_OPENED"
                    }
                )
                return redirect(next_url)
            else:
                error = "Access denied: Invalid Investigator ID or Access Key."

    logged_out = request.GET.get("logged_out") == "1"
    context = {
        "error": error,
        "logged_out": logged_out,
        "next_url": next_url,
        "demo_analysts": DEMO_ANALYSTS,
        "utc_now": evidence.now_utc_iso(),
        "demo_login": firebase_auth.demo_login_enabled(),
        "firebase_config": firebase_auth.web_config(),
        "firebase_open": firebase_auth.open_registration(),
        "firebase_sdk": firebase_auth.SDK_VERSION,
    }
    return render(request, "forensics/login.html", context)


@require_POST
def firebase_login_view(request):
    """The login page posts the Firebase ID token here (CSRF-protected). A verified, allow-listed
    email gets the same analyst session as a password login, and the sign-in is written to the
    chain-of-custody log."""
    try:
        body = json.loads(request.body or b"{}")
    except (ValueError, TypeError):
        body = {}
    try:
        who = firebase_auth.check(str(body.get("idToken") or ""))
    except firebase_auth.FirebaseLoginError as exc:
        evidence.log_custody("ANALYST_LOGIN_REFUSED", {"method": "firebase", "reason": str(exc),
                                                       "ip": _get_client_ip(request)})
        return JsonResponse({"error": str(exc)}, status=403)

    from django.contrib.auth.models import User
    username = f"firebase:{who['uid']}"[:150]
    user, first_time = User.objects.get_or_create(username=username)
    if first_time:
        evidence.log_custody("ANALYST_REGISTERED", {
            "username": who["email"], "method": "firebase", "provider": who["provider"],
            "firebase_uid": who["uid"], "ip": _get_client_ip(request),
        })
    changed = False
    if user.email != who["email"]:
        user.email, changed = who["email"], True
    if user.has_usable_password():
        user.set_unusable_password()       # Firebase accounts never sign in with a Django password
        changed = True
    if changed:
        user.save()
    login(request, user)                   # new session key: no session fixation

    role, clearance = "Forensic Investigator", "Level 3 (Standard DFIR)"
    request.session["analyst_logged_in"] = True
    request.session["analyst_username"] = who["email"]
    request.session["analyst_name"] = who["name"]
    request.session["analyst_role"] = role
    request.session["analyst_clearance"] = clearance
    request.session["auth_method"] = "firebase"
    evidence.log_custody("ANALYST_AUTHENTICATED", {
        "username": who["email"], "method": "firebase", "provider": who["provider"],
        "firebase_uid": who["uid"], "role": role, "clearance": clearance,
        "ip": _get_client_ip(request), "status": "AUTHORIZED_SESSION_OPENED",
    })
    next_url = str(body.get("next") or "/start/")
    if not url_has_allowed_host_and_scheme(next_url, allowed_hosts={request.get_host()},
                                           require_https=request.is_secure()):
        next_url = "/start/"
    return JsonResponse({"success": True, "next": next_url})


def logout_view(request):
    username = request.session.get("analyst_username") or (request.user.username if request.user.is_authenticated else "unknown")
    if username != "unknown":
        client_ip = _get_client_ip(request)
        evidence.log_custody(
            "ANALYST_LOGOUT",
            {
                "username": username,
                "ip": client_ip,
                "status": "SESSION_TERMINATED"
            }
        )
    logout(request)
    request.session.flush()
    return redirect("/login/?logged_out=1")


def index(request):
    if not request.user.is_authenticated and not request.session.get("analyst_logged_in"):
        return redirect("/login/")   # signing in lands on the start page
    conn = database.connect()
    context = _get_case_context(conn, request)
    conn.close()
    # "Go live" opens the dashboard even before the first log line arrives; it fills in by itself.
    live_view = request.GET.get("live") == "1"
    if not context["has_data"] and not live_view:
        # An empty case (fresh start, or just wiped) begins at the choice: upload logs or go live.
        return redirect("/start/")
    context["show_dashboard"] = context["has_data"] or live_view
    context["waiting_live"] = live_view and not context["has_data"]
    # A live case gets its evidence from connected servers, so the sidebar drops the file upload
    # and the sample loaders. Told from the case itself, not just the URL: the page reloads to a
    # plain "/" once the first live lines arrive.
    context["live_mode"] = live_view or any(s.get("live") for s in pipeline.load_source_settings().values())
    return render(request, "forensics/index.html", context)


def _ago(seconds) -> str:
    if seconds is None:
        return "never"
    seconds = int(seconds)
    if seconds < 30:
        return "streaming now"
    for size, unit in ((86400, "day"), (3600, "hour"), (60, "min")):
        if seconds >= size:
            n = seconds // size
            return f"{n} {unit}{'s' if n > 1 and unit != 'min' else ''} ago"
    return f"{seconds} s ago"


def start(request):
    """The page after sign-in: analyse uploaded files (left) or go live with streaming logs (right)."""
    if not request.user.is_authenticated and not request.session.get("analyst_logged_in"):
        return redirect(f"/login/?next={request.path}")
    conn = database.connect()
    try:
        stats = database.stats(conn)
        detections = database.get_detections(conn)
    finally:
        conn.close()
    checks = evidence.verify(log=False)

    # Uploaded files (live segments are listed on the right instead), newest first, one row per file.
    uploads = {}
    for m in evidence.load_manifest():
        label = m.get("source_label") or ""
        if "live__" in label:          # live segments, also ones re-filed under evidence/
            continue
        row = uploads.setdefault(label, {"label": label, "size": 0, "when": ""})
        row["size"] += m.get("size_bytes") or 0
        row["when"] = max(row["when"], m.get("ingested_utc") or "")
    recent_uploads = sorted(uploads.values(), key=lambda r: r["when"], reverse=True)[:RECENT_MAX]
    nice = lambda t: (t or "-").replace("T", " ").rstrip("Z")[:16]
    for r in recent_uploads:
        r["when"] = nice(r["when"]) + " UTC"
        r["short"] = _short_label(r["label"])

    # Live sources that have sent lines, most recently heard first.
    recent_live = []
    for src in live.status()["sources"]:
        recent_live.append({**src, "ago": _ago(src.get("seconds_since_last")),
                            "streaming": (src.get("seconds_since_last") or 1e9) < 30})
    recent_live.sort(key=lambda r: r["seconds_since_last"] if r["seconds_since_last"] is not None else 1e12)

    name = request.session.get("analyst_name") or (request.user.get_username() if request.user.is_authenticated else "analyst")
    return render(request, "forensics/start.html", {
        "stats": stats,
        "span": f"{nice(stats.get('first'))} to {nice(stats.get('last'))} UTC",
        "alerts": len(detections),
        "crit_high": sum(1 for d in detections if d.get("severity") in ("CRITICAL", "HIGH")),
        "evidence_files": len(checks),
        "evidence_ok": bool(checks) and all(c["status"] == "OK" for c in checks),
        "recent_uploads": recent_uploads,
        "recent_live": recent_live[:RECENT_MAX],
        "streaming_now": sum(1 for r in recent_live if r["streaming"]),
        "timezones": TIMEZONES,
        "selected_tz": request.session.get("selected_tz") or "UTC",
        "analyst_name": name,
        "analyst_role": request.session.get("analyst_role") or "Incident Responder",
    })


# Where a time zone is (for the event panel). Only the city that names the zone, never a guessed office.
_TZ_PLACES = {
    "Europe/London": ("London", "United Kingdom", "UK", "🇬🇧"),
    "America/New_York": ("New York", "United States", "USA", "🇺🇸"),
    "America/Chicago": ("Chicago", "United States", "USA", "🇺🇸"),
    "America/Denver": ("Denver", "United States", "USA", "🇺🇸"),
    "America/Los_Angeles": ("Los Angeles", "United States", "USA", "🇺🇸"),
    "Asia/Kolkata": ("Kolkata", "India", "India", "🇮🇳"),
    "Asia/Calcutta": ("Kolkata", "India", "India", "🇮🇳"),
    "Europe/Berlin": ("Berlin", "Germany", "Germany", "🇩🇪"),
    "Europe/Paris": ("Paris", "France", "France", "🇫🇷"),
    "Asia/Singapore": ("Singapore", "Singapore", "Singapore", "🇸🇬"),
    "Asia/Tokyo": ("Tokyo", "Japan", "Japan", "🇯🇵"),
    "Asia/Dubai": ("Dubai", "United Arab Emirates", "UAE", "🇦🇪"),
    "Australia/Sydney": ("Sydney", "Australia", "Australia", "🇦🇺"),
}
_settings_cache = {"mtime": None, "path": None, "value": {}}
# "<date> <host> <program>[<pid>]: " at the start of a syslog line (classic or ISO time, optional <PRI>)
_SYSLOG_PROGRAM = re.compile(
    r"^(?:<\d+>\d?\s*)?(?:[A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2}|\d{4}-\d{2}-\d{2}T\S+)\s+\S+\s+"
    r"([A-Za-z0-9_\-./]+)(?:\[(\d+)\])?:\s")
_REQUEST = re.compile(r'"[A-Z]+ (\S+) HTTP/[\d.]+"')


def _source_settings() -> dict:
    """The time zone / skew / host each source was parsed with (re-read only when the file changes)."""
    path = config.SOURCE_SETTINGS_PATH
    try:
        mtime = path.stat().st_mtime
    except OSError:
        return {}
    if _settings_cache["mtime"] != mtime or _settings_cache["path"] != path:
        _settings_cache.update(mtime=mtime, path=path, value=pipeline.load_source_settings())
    return _settings_cache["value"]


def _fmt_offset(td) -> str:
    mins = int(td.total_seconds() // 60)
    sign = "+" if mins >= 0 else "-"
    return f"{sign}{abs(mins) // 60:02d}:{abs(mins) % 60:02d}"


def enrich_event_geo(e: dict) -> dict:
    """Adds the panel's time facts to one event, using only what ARIXA knows: the raw line, and the
    time zone, clock fix and host recorded for its source. Nothing is filled in from the file name."""
    from zoneinfo import ZoneInfo
    raw = e.get("raw_log") or ""
    src = (e.get("source_file") or "").replace("\\", "/")
    s = _source_settings().get(src) or {}
    tz_name = s.get("timezone") or ""
    skew = int(s.get("skew_seconds") or 0)

    # 1. The time as written in the line, and any offset the line carries itself
    raw_time, raw_offset, raw_offset_badge = "", "", ""
    m = re.match(r"^(?:<\d+>\d?\s*)?([A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})", raw)
    if m:
        raw_time, raw_offset_badge = " ".join(m.group(1).split()), "no offset in the line"
    else:
        m = re.search(r"\[(\d{2}/[A-Za-z]{3}/\d{4}:\d{2}:\d{2}:\d{2})(?:\s+([+-]\d{4}))?\]", raw)
        if m:
            raw_time = m.group(1) + (f" {m.group(2)}" if m.group(2) else "")
            if m.group(2):
                raw_offset = f"{m.group(2)[:3]}:{m.group(2)[3:]}"
        else:
            m = re.search(r"(\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?)(Z|[+-]\d{2}:?\d{2})?", raw)
            if m:
                raw_time = m.group(1) + (m.group(2) or "")
                if m.group(2):
                    raw_offset = "+00:00" if m.group(2) == "Z" else (
                        m.group(2) if ":" in m.group(2) else f"{m.group(2)[:3]}:{m.group(2)[3:]}")
        if raw_offset:
            raw_offset_badge = f"offset in the line: UTC{raw_offset}"

    # 2. The zone's real offset on this event's date (summer time aware)
    utc = None
    try:
        utc = datetime.fromisoformat((e.get("timestamp_utc") or "").replace("Z", "+00:00"))
    except ValueError:
        pass
    zone_offset, zone_abbr = "", ""
    if tz_name and utc:
        try:
            local = (utc - timedelta(seconds=skew)).astimezone(ZoneInfo(tz_name))
            zone_offset, zone_abbr = _fmt_offset(local.utcoffset()), local.tzname() or ""
        except Exception:                      # noqa: BLE001 - an unknown zone name: show it as is
            pass

    # 3. Location = the city that names the zone (not a guess about where the server stands)
    city, country, short, flag = _TZ_PLACES.get(tz_name) or (
        (tz_name.split("/")[-1].replace("_", " "), "", "", "🌐") if tz_name else ("", "", "", "🌐"))

    # 4. Clock fix and the sum that turned the written time into UTC
    if skew:
        skew_text = f"{skew:+d} s ({'clock ran slow' if skew > 0 else 'clock ran fast'}; {abs(skew)} s " \
                    f"{'added' if skew > 0 else 'taken off'})"
    else:
        skew_text = "0 s (no clock fix applied)"
    utc_part = utc.strftime("%H:%M:%S") if utc else ""
    used = raw_offset or zone_offset
    if raw_time and utc_part and used:
        clock = re.search(r"(?<!\d)\d{2}:\d{2}:\d{2}(?!\d)", raw_time)   # not "26:09:25" out of "2026:09:25:02"
        formula = (f"{clock.group(0) if clock else raw_time} at UTC{used}"
                   + (f" {skew:+d} s" if skew else "") + f" = {utc_part}Z")
    else:
        formula = ""

    # 5. Does the offset in the line agree with the configured zone on that date?
    tz_verified, tz_note = True, ""
    if raw_offset and zone_offset:
        if raw_offset == zone_offset:
            tz_note = f"✓ Offset in the line (UTC{raw_offset}) matches {tz_name} on that date ({zone_abbr})."
        else:
            tz_verified = False
            tz_note = (f"⚠️ Offset in the line is UTC{raw_offset}, but {tz_name} was UTC{zone_offset} ({zone_abbr}) "
                       f"on that date. ARIXA used the offset written in the line.")
    elif tz_name and zone_offset and not raw_offset:
        tz_note = f"The line has no offset; ARIXA read it as {tz_name} time (UTC{zone_offset}, {zone_abbr} on that date)."

    # 6. Host and program: only what the line or the source's settings actually say
    if not e.get("host") or e.get("host") == "—":
        e["host"] = s.get("host") or parsers.host_for(src, {}) or ""
    if not e.get("program") or e.get("program") == "—":
        pm = _SYSLOG_PROGRAM.match(raw)
        e["program"], e["pid"] = (pm.group(1), pm.group(2) or "") if pm else ("", "")

    # 7. A web address with %-codes, decoded so a person can read it (the raw line stays as written)
    rq = _REQUEST.search(raw)
    decoded = parsers.decode_url(rq.group(1)) if rq else ""
    e["decoded_request"] = decoded if rq and decoded != rq.group(1) else ""

    e.update(raw_time=raw_time, raw_offset=raw_offset, raw_offset_badge=raw_offset_badge, formula=formula,
             country=country, country_short=short, city=city, flag=flag,
             location=f"{city}, {country}" if country and country != city else city,
             timezone=tz_name, offset=(f"UTC{zone_offset} ({zone_abbr})" if zone_offset else ""),
             skew_text=skew_text, tz_verified=tz_verified, tz_note=tz_note)
    return e


TIMELINE_PAGE_MAX = 1000          # most rows one /api/events/ page may return


BUCKET_MINUTES = (1, 5, 10, 60)
MAX_FILLED_BUCKETS = 3000


def _fill_bucket_gaps(buckets, minutes):
    """Add empty buckets between the first and last one, so a quiet stretch shows as a gap on the
    chart instead of the bars closing up. Skipped when that would mean too many bars."""
    keys = sorted(k for k in buckets if k != "unknown")
    if len(keys) < 2:
        return
    fmt = "%Y-%m-%dT%H:%M:%SZ"
    try:
        first, last = datetime.strptime(keys[0], fmt), datetime.strptime(keys[-1], fmt)
    except ValueError:
        return
    step = timedelta(minutes=minutes)
    if (last - first) / step > MAX_FILLED_BUCKETS:
        return
    cur = first
    while cur < last:
        cur += step
        buckets.setdefault(cur.strftime(fmt), {"CRITICAL": 0, "HIGH": 0, "WARN": 0, "INFO": 0, "total": 0})


def _int_param(request, name, default, low, high):
    try:
        value = int(request.GET.get(name, default))
    except (TypeError, ValueError):
        value = default
    return max(low, min(high, value))


@analyst_required
def api_events(request):
    """
    Filtered events API with search, facet filters and activity bucket calculation.

    Paging (the Timeline tab asks for a page at a time instead of every event):
      limit   rows to return, 1..1000 (leave it out to get every match, as before)
      offset  index of the first row within the filtered, time-ordered list
      anchor  "end" returns the last `limit` rows (the newest events)
    `count`, `buckets` and `severities` always describe the whole filtered set.
    """
    conn = database.connect()
    all_events = database.all_events(conn)
    # det: only the events of these detections (a technique or attack step clicked on the Overview)
    det_ids = {int(x) for x in request.GET.get("det", "").split(",") if x.strip().isdigit()}
    detections = database.get_detections(conn)
    conn.close()
    # Each of det / tactic / rule narrows to the events behind the matching detections.
    id_sets = []
    if det_ids:
        id_sets.append({i for d in detections if d["id"] in det_ids for i in d["event_ids"]})
    tactic_filter = request.GET.get("tactic", "").strip()
    if tactic_filter:
        id_sets.append({i for d in detections
                        if tactic_filter in attack_map.TECHNIQUE_TACTICS.get(d.get("mitre"), [])
                        for i in d["event_ids"]})
    rule_filter = request.GET.get("rule", "").strip()
    if rule_filter:
        id_sets.append({i for d in detections if d["rule"] == rule_filter for i in d["event_ids"]})
    id_filter = set.intersection(*id_sets) if id_sets else None
    etype_filter = request.GET.get("etype", "").strip()
    http_filter = request.GET.get("http", "").strip()

    q = request.GET.get("q", "").strip().lower()
    sev_filter = request.GET.getlist("severity") or [s.strip() for s in request.GET.get("sev", "").split(",") if s.strip()]
    ip_filter = request.GET.get("ip", "").strip()
    user_filter = request.GET.get("user", "").strip()
    source_filter = request.GET.get("source", "").strip()
    start_time = request.GET.get("start", "").strip()
    end_time = request.GET.get("end", "").strip()
    # last: only the last N minutes (live mode), counted back from now in UTC
    last_min = _int_param(request, "last", 0, 0, 7 * 24 * 60)
    if last_min:
        since = (datetime.now(timezone.utc) - timedelta(minutes=last_min)).strftime("%Y-%m-%dT%H:%M:%SZ")
        start_time = max(start_time, since)

    filtered = []
    sev_counts = {"CRITICAL": 0, "HIGH": 0, "WARN": 0, "INFO": 0}

    # Location fields are only needed to match a search; otherwise only the page sent back
    # gets them (working them out for 30,000 events on every request was the slow part).
    for e in all_events:
        if q:
            enrich_event_geo(e)
        sev = e.get("severity", "INFO")
        if sev in sev_counts:
            sev_counts[sev] += 1

        if sev_filter and sev not in sev_filter:
            continue
        if id_filter is not None and e.get("id") not in id_filter:
            continue
        if etype_filter and event_type(e.get("event_summary")) != etype_filter:
            continue
        if http_filter and http_class(e.get("event_summary")) != http_filter:
            continue
        if ip_filter and e.get("source_ip") != ip_filter:
            continue
        if user_filter and e.get("username") != user_filter:
            continue
        if source_filter and e.get("source_file") != source_filter:
            continue
        if start_time and e.get("timestamp_utc") < start_time:
            continue
        if end_time and e.get("timestamp_utc") > end_time:
            continue
        if q:
            match = False
            for field in ("raw_log", "event_summary", "source_ip", "username", "host", "program", "country", "city", "location"):
                val = str(e.get(field) or "").lower()
                if q in val:
                    match = True
                    break
            if not match:
                continue

        filtered.append(e)

    # Activity chart: events per bucket of 1, 5, 10 (default) or 60 minutes, UTC.
    try:
        bucket_min = int(request.GET.get("bucket", "10"))
    except ValueError:
        bucket_min = 10
    if bucket_min not in BUCKET_MINUTES:
        bucket_min = 10
    buckets = {}
    for e in filtered:
        t = e.get("timestamp_utc", "")
        if len(t) >= 16 and t[13] == ":":
            m = int(t[14:16]) // bucket_min * bucket_min if bucket_min < 60 else 0
            bucket_key = f"{t[:14]}{m:02d}:00Z"
        else:
            bucket_key = "unknown"
        if bucket_key not in buckets:
            buckets[bucket_key] = {"CRITICAL": 0, "HIGH": 0, "WARN": 0, "INFO": 0, "total": 0}
        sev = e.get("severity", "INFO")
        if sev in buckets[bucket_key]:
            buckets[bucket_key][sev] += 1
        buckets[bucket_key]["total"] += 1
    _fill_bucket_gaps(buckets, bucket_min)

    sorted_buckets = [
        {"time": k, **v} for k, v in sorted(buckets.items(), key=lambda x: x[0])
    ]

    # The summary cards for the filtered set: a detection counts when any of its events is in it.
    shown_ids = {e.get("id") for e in filtered}
    shown_dets = [d for d in detections if shown_ids.intersection(d["event_ids"])]
    kpis = {
        "events": len(filtered),
        "sources": len({e.get("source_file") for e in filtered if e.get("source_file")}),
        "detections": len(shown_dets),
        "crit_high": sum(1 for d in shown_dets if d.get("severity") in ("CRITICAL", "HIGH")),
        "ips": len({e.get("source_ip") for e in filtered if e.get("source_ip")}),
        "users": len({e.get("username") for e in filtered if e.get("username")}),
    }

    offset, page = 0, filtered
    if "limit" in request.GET:
        limit = _int_param(request, "limit", 200, 1, TIMELINE_PAGE_MAX)
        if request.GET.get("anchor") == "end":
            offset = max(0, len(filtered) - limit)
        else:
            offset = _int_param(request, "offset", 0, 0, max(0, len(filtered)))
        page = filtered[offset:offset + limit]
    if not q:
        for e in page:
            enrich_event_geo(e)
    # "Order not proven": the clocks cannot say whether this event came before or after a nearby one.
    if page:
        conn = database.connect()
        try:
            notes = _clock_overview(conn)[1]["events"]
        finally:
            conn.close()
        for e in page:
            if e.get("id") in notes:
                e["order_note"] = notes[e["id"]]

    return JsonResponse({
        "total": len(all_events),
        "count": len(filtered),
        "offset": offset,
        "events": page,
        "buckets": sorted_buckets,
        "bucket_minutes": bucket_min,
        "severities": sev_counts,
        "kpis": kpis,
    })


@analyst_required
def api_event_detail(request, event_id):
    conn = database.connect()
    events = database.get_events_by_ids(conn, [event_id])
    if not events:
        conn.close()
        return JsonResponse({"error": "Event not found"}, status=404)

    e = events[0]
    e.update(parsers.details_from_raw(e["log_format"], e["raw_log"]))
    enrich_event_geo(e)

    # Find citing detections
    detections = database.get_detections(conn)
    linked = [d for d in detections if event_id in d.get("event_ids", [])]
    conn.close()

    return JsonResponse({
        "event": e,
        "linked_detections": linked,
    })


@analyst_required
def api_attack_graph(request):
    conn = database.connect()
    detections = database.get_detections(conn)
    dot = attack_map.attack_graph_dot(conn, detections, GRAPH_PALETTE)
    conn.close()
    return JsonResponse({"dot": dot})


@analyst_required
def api_alerts(request):
    """Alert settings (never the webhook address) and the current alerts, for browser notifications."""
    from src import alerts
    conn = database.connect()
    try:
        detections = database.get_detections(conn)
    finally:
        conn.close()
    return JsonResponse({
        "settings": alerts.settings(),
        "alerts": [{"key": alerts.detection_key(d), "severity": d["severity"], "title": d["title"],
                    "mitre": d.get("mitre"), "source_ip": d.get("source_ip"), "username": d.get("username"),
                    "first_seen": d.get("first_seen"),
                    "next_step": (report.next_steps(d) or [{}])[0].get("text")} for d in detections],
    })


@require_POST
@analyst_required
def api_alerts_test(request):
    """Send a test message to the Slack / Discord webhook (CSRF-protected: it reaches outside)."""
    from src import alerts
    result = alerts.test()
    return JsonResponse(result, status=200 if result.get("ok") else 502 if alerts.settings()["configured"] else 400)


@analyst_required
def api_attack_overview(request):
    """The attack at a glance: the ATT&CK matrix and the step-by-step attack path per incident."""
    conn = database.connect()
    try:
        detections = database.get_detections(conn)
        path = attack_map.attack_path(conn, detections)
        steps_notes = _clock_overview(conn)[1]["steps"]
        for s in path.get("steps", []):
            if s.get("detection_id") in steps_notes:
                s["order_note"] = steps_notes[s["detection_id"]]
        return JsonResponse({"matrix": attack_map.attack_matrix(detections),
                             "path": path, "detections": len(detections)})
    finally:
        conn.close()


@analyst_required
def api_signature_hits(request):
    """What the signature rules (R5 web patterns, R8 risky commands) matched, with the matched text."""
    from src import signatures
    conn = database.connect()
    try:
        return JsonResponse(signatures.signature_hits(conn))
    finally:
        conn.close()


@analyst_required
def api_attack_graph_data(request):
    """Returns nodes and edges structured for interactive canvas (vis-network) dragging and stretching."""
    conn = database.connect()
    detections = database.get_detections(conn)
    g = attack_map._build(conn, detections)
    conn.close()

    colors = {
        "attacker": {"bg": "#450A0A", "border": "#EF4444", "text": "#FCA5A5", "icon": "🚨 "},
        "internal": {"bg": "#291A05", "border": "#F59E0B", "text": "#FDE68A", "icon": "🏢 "},
        "host": {"bg": "#0C2340", "border": "#3B82F6", "text": "#BFDBFE", "icon": "💻 "},
        "shell": {"bg": "#2E1065", "border": "#A855F7", "text": "#E9D5FF", "icon": "🐚 "},
        "account": {"bg": "#042F2E", "border": "#14B8A6", "text": "#99F6E4", "icon": "👤 "},
        "privileged": {"bg": "#500724", "border": "#EC4899", "text": "#FBCFE8", "icon": "👑 "},
        "impact": {"bg": "#422006", "border": "#D97706", "text": "#FED7AA", "icon": "🗄️ "},
    }

    nodes = []
    for node_id, (label, kind) in g.nodes.items():
        c = colors.get(kind, {"bg": "#1E293B", "border": "#64748B", "text": "#E2E8F0", "icon": ""})
        clean_label = label.replace("\n", "\n")
        display_label = f"{c['icon']}{clean_label}"
        nodes.append({
            "id": node_id,
            "label": display_label,
            "kind": kind,
            "shape": "box",
            "margin": 10,
            "borderWidth": 2,
            "color": {
                "background": c["bg"],
                "border": c["border"],
                "highlight": {
                    "background": c["border"],
                    "border": "#FFFFFF"
                },
                "hover": {
                    "background": c["border"],
                    "border": "#FFFFFF"
                }
            },
            "font": {
                "color": c["text"],
                "face": "Inter, sans-serif",
                "size": 12,
                "bold": {"color": "#FFFFFF"}
            },
            "shadow": {"enabled": True, "color": "rgba(0,0,0,0.5)", "size": 6, "x": 2, "y": 2}
        })

    sev_colors = {
        "CRITICAL": "#EF4444",
        "HIGH": "#F97316",
        "WARN": "#EAB308",
        "INFO": "#64748B"
    }

    edges = []
    for (src, dst), (labels_set, severity) in g.edges.items():
        edge_label = ", ".join(sorted(labels_set))
        color = sev_colors.get(severity, "#3B82F6")
        edges.append({
            "from": src,
            "to": dst,
            "label": edge_label,
            "arrows": "to",
            "color": {
                "color": color,
                "highlight": "#FFFFFF",
                "hover": "#FFFFFF",
                "opacity": 0.9
            },
            "width": 2.5 if severity in ("CRITICAL", "HIGH") else 1.5,
            "font": {
                "color": "#E2E8F0",
                "size": 10,
                "face": "Consolas, monospace",
                "background": "#0F172A",
                "strokeWidth": 0
            },
            "smooth": {"type": "cubicBezier", "forceDirection": "horizontal", "roundness": 0.3}
        })

    return JsonResponse({"nodes": nodes, "edges": edges})


@analyst_required
def api_attack_graph_element(request):
    """Returns detailed forensic intelligence for any clicked node or edge in the threat actor graph."""
    node_id = request.GET.get("node_id", "").strip()
    edge_from = request.GET.get("edge_from", "").strip()
    edge_to = request.GET.get("edge_to", "").strip()

    conn = database.connect()
    detections = database.get_detections(conn)
    all_events = database.all_events(conn)
    for e in all_events:
        enrich_event_geo(e)

    # 1. Edge click detail
    if edge_from and edge_to:
        g = attack_map._build(conn, detections)
        conn.close()
        edge_data = g.edges.get((edge_from, edge_to))
        if not edge_data:
            edge_data = g.edges.get((edge_to, edge_from))
            if edge_data:
                edge_from, edge_to = edge_to, edge_from

        labels, sev = edge_data if edge_data else (set(), "INFO")

        citing_dets = []
        linked_event_ids = set()
        for d in detections:
            relates = False
            for nid in (edge_from, edge_to):
                val = nid.split(":", 1)[-1]
                if val in str(d.get("source_ip", "")) or val in str(d.get("title", "")) or val in str(d.get("description", "")):
                    relates = True
            if relates:
                citing_dets.append(d)
                linked_event_ids.update(d.get("event_ids", []))

        sample_events = [e for e in all_events if e["id"] in linked_event_ids][:15]

        src_lbl = g.nodes.get(edge_from, (edge_from, "unknown"))[0]
        dst_lbl = g.nodes.get(edge_to, (edge_to, "unknown"))[0]

        return JsonResponse({
            "type": "edge",
            "source_id": edge_from,
            "target_id": edge_to,
            "source_label": src_lbl,
            "target_label": dst_lbl,
            "labels": sorted(labels),
            "severity": sev,
            "detections": citing_dets,
            "events": sample_events,
            "total_linked_events": len(linked_event_ids),
        })

    # 2. Node click detail
    if not node_id:
        conn.close()
        return JsonResponse({"error": "node_id or edge_from/edge_to required"}, status=400)

    g = attack_map._build(conn, detections)
    conn.close()

    node_info = g.nodes.get(node_id, (node_id, "unknown"))
    label, kind = node_info[0], node_info[1]

    parts = node_id.split(":", 2)
    prefix = parts[0]

    matching_events = []
    linked_detections = []
    target_users = set()
    target_hosts = set()
    source_ips = set()
    role_description = ""

    if prefix == "ip":
        ip = parts[1]
        matching_events = [e for e in all_events if e.get("source_ip") == ip]
        linked_detections = [d for d in detections if d.get("source_ip") == ip]
        for e in matching_events:
            if e.get("username"):
                target_users.add(e["username"])
            raw = e.get("raw_log", "")
            for h in ("bastion01", "prod-web01", "db01", "web01"):
                if h in raw:
                    target_hosts.add(h)
        if kind == "attacker":
            role_description = "External threat actor initiating unauthorized reconnaissance, brute force, or exploits."
        else:
            role_description = "Internal network host or pivot hop leveraged during lateral movement."

    elif prefix == "host":
        host_name = parts[1].replace("\n", " ")
        for e in all_events:
            raw = e.get("raw_log", "")
            sf = e.get("source_file", "")
            if host_name in raw or host_name in sf or any(part in raw for part in host_name.split() if len(part) > 3):
                matching_events.append(e)
                if e.get("source_ip"):
                    source_ips.add(e["source_ip"])
                if e.get("username"):
                    target_users.add(e["username"])
        ev_ids = {ev["id"] for ev in matching_events}
        linked_detections = [d for d in detections if host_name in str(d.get("description", "")) or any(eid in ev_ids for eid in d.get("event_ids", []))]
        role_description = "Server infrastructure targeted by adversary for compromise or command execution."

    elif prefix == "acct":
        host_name = parts[1]
        user_name = parts[2] if len(parts) > 2 else parts[1]
        matching_events = [e for e in all_events if e.get("username") == user_name]
        linked_detections = [d for d in detections if user_name in str(d.get("description", "")) or user_name == str(d.get("username", ""))]
        for e in matching_events:
            if e.get("source_ip"):
                source_ips.add(e["source_ip"])
        if kind == "privileged":
            role_description = "High-privilege system account (root / superuser / administrator) targeted for privilege escalation."
        else:
            role_description = "User account targeted for credential brute force, compromised, or abused for execution."

    elif prefix == "shell":
        host_name = parts[1]
        shell_path = parts[2] if len(parts) > 2 else parts[1]
        matching_events = [e for e in all_events if shell_path in e.get("raw_log", "") or shell_path in e.get("event_summary", "")]
        linked_detections = [d for d in detections if "shell" in str(d.get("rule", "")).lower() or shell_path in str(d.get("description", ""))]
        for e in matching_events:
            if e.get("source_ip"):
                source_ips.add(e["source_ip"])
        role_description = "Malicious webshell payload uploaded by attacker to establish persistence and remote command execution."

    else:
        role_description = "Forensic artifact entity within the attack graph."

    first_seen = matching_events[0].get("timestamp_utc") if matching_events else "-"
    last_seen = matching_events[-1].get("timestamp_utc") if matching_events else "-"

    connected_relationships = []
    for (src, dst), (lbls, sev) in g.edges.items():
        if src == node_id or dst == node_id:
            other_id = dst if src == node_id else src
            direction = "Outgoing ➔" if src == node_id else "Incoming ⬅"
            other_lbl = g.nodes.get(other_id, (other_id, "unknown"))[0]
            connected_relationships.append({
                "direction": direction,
                "other_node": other_lbl,
                "actions": sorted(lbls),
                "severity": sev
            })

    geo_location = None
    if matching_events:
        geo_location = {
            "flag": matching_events[0].get("flag", "🌐"),
            "location": matching_events[0].get("location", "Unknown"),
            "timezone": matching_events[0].get("timezone", "UTC"),
            "country": matching_events[0].get("country", "")
        }

    return JsonResponse({
        "type": "node",
        "id": node_id,
        "label": label,
        "kind": kind,
        "prefix": prefix,
        "role_description": role_description,
        "events_count": len(matching_events),
        "first_seen": first_seen,
        "last_seen": last_seen,
        "target_users": sorted(target_users),
        "target_hosts": sorted(target_hosts),
        "source_ips": sorted(source_ips),
        "geo": geo_location,
        "detections": linked_detections,
        "relationships": connected_relationships,
        "sample_events": matching_events[:15]
    })


@csrf_exempt
@analyst_required
def api_ingest(request):
    if request.method != "POST":
        return JsonResponse({"error": "POST required"}, status=405)

    files = request.FILES.getlist("files")
    tz = request.POST.get("timezone", "UTC")
    request.session["selected_tz"] = tz

    try:
        skew = float(request.POST.get("skew_seconds", 0))
    except ValueError:
        skew = 0.0

    overrides = {"timezone": tz, "skew_seconds": skew}

    if not files:
        manifest = evidence.load_manifest()
        if manifest:
            existing_copies = [evidence.evidence_path(m) for m in manifest if evidence.evidence_path(m).exists()]
            if existing_copies:
                pipeline.reset_outputs()
                stats = pipeline.ingest(existing_copies, overrides=overrides)
                return JsonResponse({"success": True, "stats": stats, "reanalyzed": True})
        return JsonResponse({"error": "No files provided"}, status=400)
    saved_paths = []
    config.UPLOADS_DIR.mkdir(parents=True, exist_ok=True)

    timestamp = datetime.now().strftime("%Y%m%dT%H%M%SZ")
    upload_subdir = config.UPLOADS_DIR / f"upload_{timestamp}"
    upload_subdir.mkdir(parents=True, exist_ok=True)

    for f in files:
        dest = upload_subdir / f.name
        with open(dest, "wb+") as destination:
            for chunk in f.chunks():
                destination.write(chunk)
        saved_paths.append(dest)

    try:
        stats = pipeline.ingest(saved_paths, overrides=overrides)
        return JsonResponse({"success": True, "stats": stats})
    except Exception as e:
        return JsonResponse({"error": str(e)}, status=500)


@csrf_exempt
@analyst_required
def api_load_samples(request):
    if request.method != "POST":
        return JsonResponse({"error": "POST required"}, status=405)

    pipeline.reset_outputs()
    folders = sorted(p for p in config.SAMPLE_LOGS_DIR.iterdir() if p.is_dir())
    stats = pipeline.ingest(folders)
    return JsonResponse({"success": True, "stats": stats})


@csrf_exempt
@analyst_required
def api_load_scenario(request, name):
    if request.method != "POST":
        return JsonResponse({"error": "POST required"}, status=405)

    pipeline.reset_outputs()
    sample_dir = config.PROJECT_DIR.parent / "SAMPLE_LOGS_READY_TO_USE"

    if name == "ssh":
        f = sample_dir / "01_SSH_BruteForce_and_AdminTakeover_auth.log"
        stats = pipeline.ingest([f], overrides={"timezone": "Asia/Kolkata", "skew_seconds": 0})
    elif name == "web":
        f = sample_dir / "02_Web_VulnerabilityScan_and_WebShell_access.log"
        stats = pipeline.ingest([f], overrides={"timezone": "Asia/Kolkata", "skew_seconds": 0})
    elif name == "multi":
        f1 = sample_dir / "03A_Web_Server_London_access.log"
        f2 = sample_dir / "03B_Database_Server_NewYork_auth.log"
        pipeline.ingest([f1], overrides={"timezone": "Europe/London", "skew_seconds": 0})
        stats = pipeline.ingest([f2], overrides={"timezone": "America/New_York", "skew_seconds": 180})
    elif name == "clean":
        f = sample_dir / "08_Benign_Normal_Company_Traffic_auth.log"
        stats = pipeline.ingest([f], overrides={"timezone": "Asia/Kolkata", "skew_seconds": 0})
    else:
        folders = sorted(p for p in config.SAMPLE_LOGS_DIR.iterdir() if p.is_dir())
        stats = pipeline.ingest(folders)

    return JsonResponse({"success": True, "scenario": name, "stats": stats})


EVIDENCE_ROWS_SHOWN = 50


def _manifest_page(rows: list) -> list:
    """What the dashboard prints of the evidence manifest: every file that fails its check, then the
    newest EVIDENCE_ROWS_SHOWN others, newest first. A live case files thousands of segments and
    printing them all made the page megabytes long; "Show all" loads the rest on request."""
    bad = [r for r in reversed(rows) if r["status"] != "OK"]
    good = [r for r in reversed(rows) if r["status"] == "OK"][:EVIDENCE_ROWS_SHOWN]
    return bad + good


@analyst_required
def api_evidence_manifest(request):
    """The whole evidence manifest with each copy's check result. Read-only: adds no custody line."""
    return JsonResponse(_get_evidence_status_payload())


def _get_evidence_status_payload():
    checks = evidence.verify(log=False)
    # An empty case has nothing to compare, so nothing can have been tampered with: report it as
    # "no evidence yet", never as a failed check.
    all_ok = all(c["status"] == "OK" for c in checks)
    status_map = {c["evidence_file"]: c["status"] for c in checks}
    actual_map = {c["evidence_file"]: c.get("actual_sha256") for c in checks}

    manifest = evidence.load_manifest()
    manifest_rows = []
    for m in manifest:
        st = status_map.get(m["evidence_file"], "?")
        manifest_rows.append({
            "status": st,
            "source_label": m.get("source_label"),
            "sha256": m.get("sha256"),
            "actual_sha256": actual_map.get(m["evidence_file"]),
            "size_bytes": m.get("size_bytes"),
            "ingested_utc": m.get("ingested_utc"),
            "evidence_file": m.get("evidence_file"),
        })

    custody_lines = evidence.read_custody_log()[-200:]
    custody_entries = []
    for line in reversed(custody_lines):
        parts = line.split(" | ", 2)
        if len(parts) == 3:
            custody_entries.append({
                "time": parts[0],
                "action": parts[1],
                "details": parts[2]
            })

    tampered_files = [c["evidence_file"] for c in checks if c["status"] != "OK"]

    return {
        "all_ok": all_ok,
        "empty": not checks,
        "live_unsealed": _live_unsealed(checks),
        "seal_seconds": live.SEGMENT_SECONDS,
        "total_files": len(manifest),
        "tampered_count": len(tampered_files),
        "tampered_files": tampered_files,
        "manifest": manifest_rows,
        "custody": custody_entries,
        "checks": checks,
    }


@analyst_required
def api_verify(request):
    evidence.verify(log=True)
    payload = _get_evidence_status_payload()
    return JsonResponse({
        "success": True,
        **payload
    })


@csrf_exempt
@analyst_required
def api_tamper(request):
    """Live tamper demonstration: intentionally modifies one byte in an evidence copy."""
    if request.method != "POST":
        return JsonResponse({"error": "POST required"}, status=405)

    manifest = evidence.load_manifest()
    if not manifest:
        why = (f"Live logs are sealed into evidence every {live.SEGMENT_SECONDS} s; try again once the first "
               f"sealed copy is listed." if _live_unsealed([]) else "Add logs first.")
        return JsonResponse({"error": f"No evidence copies yet, so there is nothing to tamper with. {why}",
                             **_get_evidence_status_payload()}, status=400)

    target_file = request.POST.get("file")
    target_entry = None
    if target_file:
        for m in manifest:
            if m["evidence_file"] == target_file:
                target_entry = m
                break
    if not target_entry:
        target_entry = manifest[0]

    target_path = evidence.evidence_path(target_entry)
    if not target_path.exists():
        return JsonResponse({"error": "Target file missing"}, status=404)

    # Remove read-only attribute
    os.chmod(target_path, stat.S_IWRITE | stat.S_IREAD)
    with open(target_path, "a", encoding="utf-8") as f:
        f.write("\n# TAMPERED LINE INJECTED FOR AUDIT DEMONSTRATION #\n")

    # Re-apply read-only
    os.chmod(target_path, stat.S_IREAD)

    tampered_hash = evidence.sha256_file(target_path)

    evidence.log_custody("TAMPER_SIMULATED", {
        "file": target_entry["evidence_file"],
        "source": target_entry["source_label"],
        "expected_sha256": target_entry["sha256"],
        "actual_sha256": tampered_hash,
        "note": "Analyst triggered tamper simulation"
    })
    evidence.log_custody("TAMPER_ALERT", {
        "file": target_entry["evidence_file"],
        "source": target_entry["source_label"],
        "expected_sha256": target_entry["sha256"],
        "actual_sha256": tampered_hash,
        "status": "MISMATCH",
        "alert": "CRITICAL: Hash mismatch detected! File has been altered since ingestion."
    })

    payload = _get_evidence_status_payload()
    return JsonResponse({
        "success": True,
        "tampered_file": target_entry["evidence_file"],
        **payload
    })


@csrf_exempt
@analyst_required
def api_restore_evidence(request):
    """Restores pristine content to tampered evidence files and re-verifies."""
    if request.method != "POST":
        return JsonResponse({"error": "POST required"}, status=405)

    target_file = request.POST.get("file")
    res = evidence.restore_evidence(target_file)
    payload = _get_evidence_status_payload()
    return JsonResponse({
        "success": True,
        "restored": res.get("restored", []),
        **payload
    })


@csrf_exempt
@analyst_required
def api_reset(request):
    if request.method != "POST":
        return JsonResponse({"error": "POST required"}, status=405)

    result = pipeline.delete_session()
    return JsonResponse({"success": True, "result": result})


@analyst_required
def export_report(request, fmt):
    conn = database.connect()
    stamp = datetime.now().strftime("%Y%m%d_%H%M%S")

    if fmt == "md":
        text = report.build_markdown(conn)
        conn.close()
        response = HttpResponse(text, content_type="text/markdown; charset=utf-8")
        response["Content-Disposition"] = f'attachment; filename="incident_report_{stamp}.md"'
        return response

    elif fmt == "pdf":
        out = report.export(conn, pdf=True)
        conn.close()
        if out.get("pdf") and Path(out["pdf"]).exists():
            with open(out["pdf"], "rb") as f:
                content = f.read()
            response = HttpResponse(content, content_type="application/pdf")
            response["Content-Disposition"] = f'attachment; filename="incident_report_{stamp}.pdf"'
            return response
        return HttpResponse("PDF export unavailable (check fpdf2)", status=500)

    elif fmt == "html":
        html_text = report.build_html(conn)
        conn.close()
        response = HttpResponse(html_text, content_type="text/html; charset=utf-8")
        if request.GET.get("view") == "1":
            response["Content-Disposition"] = f'inline; filename="incident_report_{stamp}.html"'
        else:
            response["Content-Disposition"] = f'attachment; filename="incident_report_{stamp}.html"'
        return response

    elif fmt == "csv":
        events = database.all_events(conn)
        conn.close()
        csv_data = report._csv(events)
        response = HttpResponse(csv_data, content_type="text/csv; charset=utf-8")
        response["Content-Disposition"] = f'attachment; filename="timeline_{stamp}.csv"'
        return response

    elif fmt == "json":
        detections = database.get_detections(conn)
        conn.close()
        response = HttpResponse(json.dumps(detections, indent=2), content_type="application/json")
        response["Content-Disposition"] = f'attachment; filename="detections_{stamp}.json"'
        return response

    elif fmt in exports.FILES:
        # Timesketch JSONL, plaso l2t_csv, STIX 2.1 bundle and ATT&CK Navigator layer (src/exports.py)
        name = exports.FILES[fmt]
        data = exports.build_all(conn)[name]
        conn.close()
        kind = {"timesketch": "application/x-ndjson", "l2t": "text/csv; charset=utf-8",
                "stix": "application/json", "navigator": "application/json"}[fmt]
        stem, ext = name.rsplit(".", 1)
        response = HttpResponse(data, content_type=kind)
        response["Content-Disposition"] = f'attachment; filename="{stem}_{stamp}.{ext}"'
        return response

    elif fmt == "zip":
        zip_bytes = report.build_case_bundle(conn)
        conn.close()
        response = HttpResponse(zip_bytes, content_type="application/zip")
        response["Content-Disposition"] = f'attachment; filename="case_bundle_{stamp}.zip"'
        return response

    conn.close()
    return HttpResponse("Unknown format", status=400)


def _ai_state(request) -> dict:
    """Everything the Local / Cloud switch needs to draw itself."""
    cloud_ok, cloud_msg = ai_helper.cloud_status()
    if ai_helper.get_mode() == "local":
        local_ai.warm_up_in_background()        # after a restart: load the model before it is needed
    local_ok, local_msg = local_ai.ready()
    can_control = local_ai.can_control() and _is_local(request) and bool(labctl.docker_path())
    return {
        "mode": ai_helper.get_mode(),
        "cloud": {"ready": cloud_ok, "message": cloud_msg},
        "local": {"ready": local_ok, "message": local_msg, **local_ai.status(), "warming": local_ai.warming()},
        "can_control": can_control,
        "job": local_ai.job(),
    }


@analyst_required
def api_ai_state(request):
    return JsonResponse(_ai_state(request))


@csrf_exempt
@analyst_required
def api_ai_mode(request):
    """Switch where the AI runs: {"mode": "local" | "cloud"}. Logged in the chain of custody."""
    if request.method != "POST":
        return JsonResponse({"error": "POST required"}, status=405)
    try:
        body = json.loads(request.body or b"{}")
    except (ValueError, TypeError):
        body = {}
    who = request.session.get("analyst_username") or request.user.username
    try:
        ai_helper.set_mode(str(body.get("mode", "")), who)
    except ValueError as exc:
        return JsonResponse({"error": str(exc)}, status=400)
    return JsonResponse(_ai_state(request))


@csrf_exempt
@analyst_required
def api_ai_local(request, action):
    """Start or stop the local model container. This computer only, fixed commands only."""
    if request.method != "POST":
        return JsonResponse({"error": "POST required"}, status=405)
    if not local_ai.can_control():
        return JsonResponse({"error": "Local AI is switched off on this server."}, status=403)
    if not _is_local(request):
        return JsonResponse({"error": "Local AI can only be started from this computer."}, status=403)
    if not labctl.docker_path():
        return JsonResponse({"error": "Docker was not found. Install and start Docker Desktop."}, status=503)
    try:
        local_ai.start_job(action)
    except ValueError as exc:
        return JsonResponse({"error": str(exc)}, status=404)
    except (RuntimeError, PermissionError) as exc:
        return JsonResponse({"error": str(exc)}, status=409)
    if action == "start":
        evidence.log_custody("LOCAL_AI_STARTED", {"model": local_ai.model()})
    return JsonResponse(_ai_state(request))


@csrf_exempt
@analyst_required
def api_ai_narrative(request):
    try:
        conn = database.connect()
        result = ai_helper.explain_incident(conn)
        conn.close()
        text = result.get("text", "")
        source = result.get("source", "summary")
        model = result.get("model") or ("Gemini AI" if source == "ai" else "Rule-based Engine")
        headline = "Guarded AI Incident Narrative" if source == "ai" else "Rule-Based Incident Summary"
        return JsonResponse({
            "engine": result.get("engine"),
            "why": result.get("why"),
            "headline": headline,
            "narrative": text,
            "text": text,
            "source": source,
            "model": model,
            "verification": result.get("verification"),
        })
    except Exception as exc:
        return JsonResponse({"error": f"AI incident explanation failed: {exc}"}, status=200)


@csrf_exempt
@analyst_required
def api_ai_ask(request):
    question = request.GET.get("q") or request.POST.get("q", "")
    if not question:
        return JsonResponse({"error": "Question parameter 'q' is required"}, status=200)

    try:
        conn = database.connect()
        out = ai_helper.natural_language_search(conn, question)
        conn.close()

        msg = out.get("message", "")
        flt = out.get("filter") or {}
        results = out.get("results") or []
        ok = out.get("ok", False)

        parts = []
        if msg:
            parts.append(msg)
        if flt:
            filter_str = ", ".join(f"{k}: {v}" for k, v in flt.items())
            parts.append(f"AI Proposed Filter: {filter_str}")
        if results:
            parts.append(f"\nTop {min(len(results), 5)} Matching Event(s):")
            for e in results[:5]:
                parts.append(f"• [#{e.get('id','')}] {e.get('timestamp_utc','')} [{e.get('severity','INFO')}] {e.get('source_ip','-')}: {e.get('event_summary', e.get('raw_log',''))}")
        elif ok:
            parts.append("\nNo events found matching the criteria.")

        return JsonResponse({
            "ok": ok,
            "model": out.get("model"),
            "engine": out.get("engine"),
            "answer": "\n".join(parts),
            "filter": flt,
            "count": len(results),
        })
    except Exception as exc:
        return JsonResponse({"error": f"AI question search failed: {exc}"}, status=200)


@csrf_exempt
@analyst_required
def api_ai_gap(request):
    try:
        conn = database.connect()
        suggestions = ai_helper.suggest_gap_regex(conn)
        conn.close()
        return JsonResponse({"suggestions": suggestions})
    except Exception as exc:
        return JsonResponse({"error": f"AI gap suggestion failed: {exc}"}, status=200)


@csrf_exempt
@analyst_required
def api_clock_apply(request):
    """
    Apply the clock check's suggested skew to one source. The suggestion is worked out again
    here (never taken from the browser); the evidence copy is re-read and the change is logged.
    """
    if request.method != "POST":
        return JsonResponse({"error": "POST required"}, status=405)
    try:
        source = json.loads(request.body or b"{}").get("source", "")
    except ValueError:
        return JsonResponse({"error": "Bad request"}, status=400)
    conn = database.connect()
    try:
        finding = next((f for f in _clock_findings(conn) if f["source"] == source), None)
    finally:
        conn.close()
    if finding is None:
        return JsonResponse({"error": f"No clock finding for {source}"}, status=404)
    if finding["status"] == "consistent":
        return JsonResponse({"success": True, "unchanged": True, "source": source})
    how = ("clock-sync line" if finding["kind"] == "sync"
           else "records shared with " + finding.get("reference", "?"))
    try:
        r = pipeline.reparse_source(source, finding["suggested_skew"], f"clock check: {how}")
    except (KeyError, ValueError) as exc:
        return JsonResponse({"error": str(exc)}, status=400)
    return JsonResponse({"success": True, **r})


@csrf_exempt
@analyst_required
def api_clock_undo(request):
    """
    Undo a clock fix: re-read one source with no skew correction, so its times are shown exactly
    as its own clock wrote them. Same checks as Apply (evidence hash first, change logged).
    """
    if request.method != "POST":
        return JsonResponse({"error": "POST required"}, status=405)
    try:
        source = json.loads(request.body or b"{}").get("source", "")
    except ValueError:
        return JsonResponse({"error": "Bad request"}, status=400)
    old = (pipeline.load_source_settings().get(source) or {}).get("skew_seconds", 0) or 0
    if not old:
        return JsonResponse({"success": True, "unchanged": True, "source": source})
    try:
        r = pipeline.reparse_source(source, 0, "undo: back to the times the log itself wrote")
    except (KeyError, ValueError) as exc:
        return JsonResponse({"error": str(exc)}, status=400)
    return JsonResponse({"success": True, **r})


MAX_CASE_ZIP = 500 * 1024 * 1024


@csrf_exempt
@analyst_required
def api_verify_bundle(request):
    """Check an uploaded case ZIP offline: files vs seal, evidence vs manifest, custody, signature."""
    if request.method != "POST":
        return JsonResponse({"error": "POST required"}, status=405)
    upload = request.FILES.get("case_zip")
    if upload is None:
        return JsonResponse({"error": "Choose a case ZIP first"}, status=400)
    if upload.size > MAX_CASE_ZIP:
        return JsonResponse({"error": "That file is larger than 500 MB"}, status=400)
    trusted = (request.POST.get("fingerprint") or "").strip() or None
    result = seal.verify_bundle(upload.read(), trusted_fingerprint=trusted)
    sealed = result.get("seal") or {}
    return JsonResponse({"ok": result["ok"], "name": upload.name, "checks": result["checks"],
                         "signed_by": (sealed.get("public_key") or {}).get("fingerprint")})


# ---------------------------------------------------------------------------
# Live streaming and the local Docker lab
# ---------------------------------------------------------------------------
MAX_LIVE_EVENTS = 400
MAX_LIVE_TAIL = 3000


@csrf_exempt
def api_live_ingest(request):
    """
    Agents POST raw log lines here (Authorization: Bearer <live token>). The batch is only queued:
    the live worker hashes it into evidence, parses it to UTC and re-runs the rules.
    """
    if request.method != "POST":
        return JsonResponse({"error": "POST required"}, status=405)
    auth = request.headers.get("Authorization", "")
    if not labctl.check_token(auth[7:] if auth.startswith("Bearer ") else ""):
        return JsonResponse({"error": "bad or missing live token"}, status=401)
    try:
        settings = live.check_settings(request.headers.get("X-Arixa-Source", ""),
                                       request.headers.get("X-Arixa-Timezone", "UTC"),
                                       request.headers.get("X-Arixa-Skew", "0"),
                                       request.headers.get("X-Arixa-Host", ""))
        lines = live.receive(request.headers["X-Arixa-Source"], request.body, settings)
    except ValueError as exc:
        return JsonResponse({"error": str(exc)}, status=400)
    live.ensure_worker()
    return JsonResponse({"queued_lines": lines})


def _is_local(request) -> bool:
    return request.META.get("REMOTE_ADDR") in {"127.0.0.1", "::1"}


_containers_cache = {"at": 0.0, "rows": []}


def _attack_detections(attack: dict) -> list[dict]:
    """Which of the running/last attack's expected rules have actually fired since it started.
    Drives the "was it caught?" badge. A 10-minute floor absorbs container clock skew and the
    lag before the live worker re-runs the rules."""
    from datetime import timezone, timedelta
    expected = attack.get("detect") or []
    started = attack.get("started")
    if not expected or not started:
        return []
    floor = datetime.fromtimestamp(started, tz=timezone.utc) - timedelta(minutes=10)
    conn = database.connect()
    try:
        dets = database.get_detections(conn)
    finally:
        conn.close()
    matched = {}
    for d in dets:
        if d["rule"] in expected and d["rule"] not in matched and d.get("last_seen"):
            if normalize.from_iso(d["last_seen"]) >= floor:
                matched[d["rule"]] = {"rule": d["rule"], "title": d["title"],
                                      "mitre": d.get("mitre"), "last_seen": d["last_seen"]}
    return [matched[r] for r in expected if r in matched]


def _lab_state(request, catalog=True) -> dict:
    """Lab state for the Live Lab page. The attack catalogue never changes while the server runs,
    so the 2-second poll leaves it out (catalog=False) once the page has it."""
    import time as _time
    on = labctl.enabled() and _is_local(request)
    state = {"enabled": on, "docker": bool(labctl.docker_path()) if on else False,
             "job": labctl.job(), "attack": labctl.attack(), "containers": []}
    if catalog:
        state.update(attacks=labctl.catalog() if on else [], levels=list(labctl.LEVELS))
    if on and state["docker"]:
        if _time.time() - _containers_cache["at"] > 3 or labctl.job()["running"]:
            _containers_cache.update(at=_time.time(), rows=labctl.containers())
        state["containers"] = _containers_cache["rows"]
        traffic_up = any(c["service"] == "normal-traffic" and c["state"] == "running" for c in state["containers"])
        state["speed"] = labctl.speed(can_read=traffic_up and not labctl.job()["running"]) if traffic_up else None
    state["speeds"] = list(labctl.SPEEDS) if on else []
    state["clock_machines"] = list(labctl.CLOCK_MACHINES) if on else []
    state["clock_limit"] = labctl.CLOCK_LIMIT
    if on:
        state["attack"]["detected"] = _attack_detections(state["attack"])
    return state


@analyst_required
def api_live_updates(request):
    """Everything the Live Lab page needs, in one poll: new events, alerts, source health, lab state."""
    live.ensure_worker()
    try:
        since = int(request.GET.get("since", "0"))
    except ValueError:
        since = 0
    # tail=N: the first load of the page takes only the newest N events, not the whole case
    tail = _int_param(request, "tail", 0, 0, MAX_LIVE_TAIL)
    settings = pipeline.load_source_settings()
    live_sources = {k for k, v in settings.items() if v.get("live")}
    conn = database.connect()
    try:
        # Counted BEFORE the rows are read: a line landing in between is then fetched but not counted,
        # so the total can only run short when rows were really removed (a reset or re-parse) and the
        # page never mistakes ordinary new lines for that.
        total = conn.execute("SELECT COUNT(*) FROM timeline_events").fetchone()[0]
        cols = ("SELECT id, timestamp_utc, source_file, log_format, source_ip, username, severity, "
                "event_summary, raw_log FROM timeline_events ")
        if tail:
            rows = conn.execute(cols + "ORDER BY id DESC LIMIT ?", (tail,)).fetchall()[::-1]
        else:
            rows = conn.execute(cols + "WHERE id > ? ORDER BY id LIMIT ?", (since, MAX_LIVE_EVENTS)).fetchall()
        flagged = database.flagged_event_ids(conn)
        detections = database.get_detections(conn)
        clock = [f for f in _clock_findings(conn) if f["source"] in live_sources]
    finally:
        conn.close()
    events = []
    for r in rows:
        year = (settings.get(r["source_file"]) or {}).get("year") or datetime.now().year
        written, zone = live.as_written(r["raw_log"], year)
        events.append({"id": r["id"], "utc": r["timestamp_utc"], "source": r["source_file"],
                       "host": r["source_file"].split("/")[0], "severity": r["severity"],
                       "ip": r["source_ip"], "user": r["username"], "summary": r["event_summary"],
                       "raw": r["raw_log"][:300], "written": written, "written_zone": zone,
                       "flagged": r["id"] in flagged})
    alerts = [{"rule": d["rule"], "severity": d["severity"], "title": d["title"], "mitre": d.get("mitre"),
               "description": d["description"], "first_seen": d.get("first_seen"),
               "last_seen": d.get("last_seen")} for d in detections]
    findings = [{"source": f["source"], "status": f["status"], "suggested_skew": f.get("suggested_skew"),
                 "applied_skew": f.get("applied_skew"), "explain": f.get("explain")} for f in clock]
    return JsonResponse({"events_total": total, "events": events, "alerts": alerts, "clock": findings,
                         "flagged_ids": sorted(flagged)[-5000:],
                         "live": live.status(), "lab": _lab_state(request, catalog=request.GET.get("catalog") == "1"),
                         "tz": {k: v.get("timezone") for k, v in settings.items() if v.get("live")}})


@csrf_exempt
@analyst_required
def api_lab_control(request, action):
    """Start / stop / reset the lab or launch its attack. Local machine only, fixed commands only."""
    if request.method != "POST":
        return JsonResponse({"error": "POST required"}, status=405)
    if not labctl.enabled():
        return JsonResponse({"error": "The Docker lab is switched off on this server."}, status=403)
    if not _is_local(request):
        return JsonResponse({"error": "The Docker lab can only be controlled from this computer."}, status=403)
    if not labctl.docker_path():
        return JsonResponse({"error": "Docker was not found. Install and start Docker Desktop."}, status=503)
    url = f"http://host.docker.internal:{request.get_port()}"
    try:
        if action == "start":
            live.ensure_worker()
            labctl.start_job("up", url)
        elif action == "stop":
            labctl.start_job("down", then=live.seal_all)
        elif action == "reset":
            def fresh_case():
                live.seal_all()
                pipeline.reset_outputs()
                evidence.log_custody("LIVE_LAB_RESET", {"note": "lab stopped and timeline cleared; "
                                                                "evidence copies and custody log kept"})
            labctl.start_job("down", then=fresh_case)
        elif action == "attack":
            try:
                body = json.loads(request.body or b"{}")
            except (ValueError, TypeError):
                body = {}
            name = body.get("name", labctl.DEFAULT_ATTACK)
            level = body.get("level", "normal")
            # Validated here and again in labctl against the fixed whitelist; a bad name/level
            # is a 400, never reaches docker.
            labctl.start_attack(name, level)
        elif action == "speed":
            try:
                body = json.loads(request.body or b"{}")
            except (ValueError, TypeError):
                body = {}
            # Checked against labctl.SPEEDS; only that number is written, through stdin.
            labctl.set_speed(body.get("speed"))
        elif action in ("clock", "clock-read"):
            try:
                body = json.loads(request.body or b"{}")
            except (ValueError, TypeError):
                body = {}
            if not isinstance(body, dict):
                body = {}
            # The machine is checked against labctl.CLOCK_MACHINES and the number against CLOCK_LIMIT;
            # only that whole number is written, through stdin.
            machine = str(body.get("machine", ""))
            if action == "clock":
                seconds = labctl.set_clock(machine, body.get("seconds"))
                # its chronyd line lands within seconds: re-check clocks on every poll for a while
                _clock_cache["fresh_until"] = time.time() + 30
                evidence.log_custody("LIVE_LAB_CLOCK_SET", {
                    "machine": machine, "clock_offset_seconds": seconds,
                    "note": "lab exercise: this server's clock was set wrong on purpose from the Live Lab page"})
            else:
                seconds = labctl.read_clock(machine)
            return JsonResponse({"success": True, "machine": machine, "seconds": seconds})
        else:
            return JsonResponse({"error": "unknown action"}, status=404)
    except ValueError as exc:
        return JsonResponse({"error": str(exc)}, status=400)
    except RuntimeError as exc:
        return JsonResponse({"error": str(exc)}, status=409)
    return JsonResponse({"success": True, "lab": _lab_state(request)})


def live_lab(request):
    if not request.user.is_authenticated and not request.session.get("analyst_logged_in"):
        return redirect(f"/login/?next={request.path}")
    return render(request, "forensics/live.html", {})


@analyst_required
def api_live_agent_help(request):
    """How to point a real server's agent at this ARIXA (the token is shown only to a logged-in analyst)."""
    return JsonResponse({"token": labctl.live_token(),
                         "ingest_url": request.build_absolute_uri("/api/live/ingest/")})


@analyst_required
def api_case_version(request):
    """A cheap fingerprint of the case. The dashboard polls it and refreshes its panels only when it
    changes (new live lines, new alerts, a clock fix, new evidence or custody entries)."""
    conn = database.connect()
    try:
        ev = conn.execute("SELECT COUNT(*), COALESCE(MAX(id), 0) FROM timeline_events").fetchone()
        det = conn.execute("SELECT COUNT(*), COALESCE(MAX(id), 0) FROM detections").fetchone()
        gaps = conn.execute("SELECT COUNT(*) FROM parsing_gaps").fetchone()[0]
    finally:
        conn.close()

    def stamp(path):
        try:
            st = path.stat()
            return f"{st.st_size}.{st.st_mtime_ns}"
        except OSError:
            return "-"

    parts = [ev[0], ev[1], det[0], det[1], gaps, stamp(config.CUSTODY_LOG_PATH),
             stamp(config.MANIFEST_PATH), stamp(config.SOURCE_SETTINGS_PATH)]
    streaming = [s["source"] for s in live.status()["sources"]
                 if s.get("seconds_since_last") is not None and s["seconds_since_last"] < 30]
    return JsonResponse({"version": "|".join(str(p) for p in parts), "events": ev[0],
                         "detections": det[0], "streaming": streaming,
                         "asset_v": asset_version()})

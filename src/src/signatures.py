"""
signatures.py - what the signature (pattern-matching) rules found, ready for the dashboard.

Rules R5 (web attack patterns) and R8 (risky commands and Windows events) match log lines
against known attack fingerprints. This module reads their alerts back and, for each hit,
re-reads the original raw line to show exactly WHICH text matched, so an analyst (or a judge)
can check every match by eye. Nothing new is stored: the raw line stays the source of truth.
"""
import os
from collections import Counter

from src import database, detect, parsers

SEVERITY_RANK = {"INFO": 0, "WARN": 1, "HIGH": 2, "CRITICAL": 3}
EXAMPLES = 3            # matched lines shown per attack type / technique
CLIP = 240              # longest text shown around a match


def _clip(text: str, start: int, end: int, width: int = CLIP):
    """Cut long text down to `width` characters around the match; return (text, start, end)."""
    if len(text) <= width:
        return text, start, end
    lo = max(0, min(start - width // 3, len(text) - width))
    hi = lo + width
    prefix = "…" if lo else ""
    suffix = "…" if hi < len(text) else ""
    cut = prefix + text[lo:hi] + suffix
    shift = len(prefix) - lo
    return cut, max(start + shift, len(prefix)), min(end + shift, len(cut) - len(suffix))


def _pick(items, key, n=EXAMPLES):
    """Up to n items, preferring ones that differ by `key` (another IP, another payload)."""
    seen, first, rest = set(), [], []
    for item in items:
        k = key(item)
        (rest if k in seen else first).append(item)
        seen.add(k)
    return (first + rest)[:n]


def _events(conn, ids) -> list[dict]:
    """Events by id, in chunks small enough for any SQLite build."""
    ids = list(ids)
    out = []
    for i in range(0, len(ids), 900):
        out += database.get_events_by_ids(conn, ids[i:i + 900])
    return out


def _matched(m: dict) -> str:
    return m["text"][m["span"][0]:m["span"][1]] if m.get("span") else m["text"]


def _web_match(e: dict, attack: str):
    """Where the attack pattern matched in a web request: the URL (decoded) or the User-Agent."""
    m = parsers.ACCESS_RE.match(e["raw_log"])
    if not m:
        return None
    g = m.groupdict()
    pattern = dict(parsers.ATTACK_PATTERNS)[attack]
    path = g.get("path") or ""
    for where, original in (("URL", path), ("User-Agent", g.get("agent") or "")):
        decoded = parsers.decode_url(original)
        hit = pattern.search(decoded)
        if hit:
            text, s, end = _clip(decoded, hit.start(), hit.end())
            return {"where": where, "text": text, "span": [s, end],
                    "encoded_from": original[:CLIP] if decoded != original else None,
                    "status": int(g["status"]) if str(g.get("status", "")).isdigit() else None,
                    "method": g.get("method")}
    return None


def _web(conn, detections) -> tuple[list, set]:
    by_type = {name: [] for name, _ in parsers.ATTACK_PATTERNS}
    for d in detections:
        attack = d["rule"][3:] if d["rule"].startswith("R5-") else None
        if attack in by_type:
            by_type[attack] += d["event_ids"]

    rows, ips = [], set()
    for attack, ids in by_type.items():
        severity, mitre, title = parsers.ATTACK_LABELS[attack]
        hits = []
        for e in _events(conn, sorted(set(ids))):
            match = _web_match(e, attack)
            if match:
                hits.append((e, match))
        answered = [h for h in hits if h[1]["status"] and 200 <= h[1]["status"] < 300]
        ip_counts = Counter(e["source_ip"] for e, _ in hits if e["source_ip"])
        ips |= set(ip_counts)
        # Show answered (2xx) requests first: those are the ones that may have worked.
        hits.sort(key=lambda h: (not (h[1]["status"] and 200 <= h[1]["status"] < 300), h[0]["timestamp_utc"]))
        rows.append({
            "key": attack, "title": title, "severity": severity, "mitre": mitre,
            "pattern": PATTERN_HELP[attack],
            "total": len(hits), "answered": len(answered), "failed": len(hits) - len(answered),
            "ips": [ip for ip, _ in ip_counts.most_common(5)],
            "examples": [{"id": e["id"], "time": e["timestamp_utc"], "ip": e["source_ip"],
                          "source_file": os.path.basename(e["source_file"]),
                          "raw": e["raw_log"][:400], **match}
                         for e, match in _pick(hits, lambda h: (h[0]["source_ip"], _matched(h[1])))],
        })
    return rows, ips


def _command_match(e: dict, details: dict, mitre: str, title: str):
    """The command text and the part of it that matched one of R8's signatures."""
    kind = details.get("kind")
    if kind in detect.SENSITIVE_EVENTS:
        code = {"account_created": "4720", "log_cleared": "1102"}[kind]
        return {"text": details.get("command") or e["event_summary"], "span": None,
                "signature": f"Windows Security event ID {code}"}
    command = details.get("command") or e["event_summary"].split(": ", 1)[-1]
    for pattern, p_mitre, p_title, _ in detect.SENSITIVE_COMMANDS:
        if p_mitre == mitre and p_title == title:
            hit = pattern.search(command)
            if hit:
                text, s, end = _clip(command, hit.start(), hit.end())
                return {"text": text, "span": [s, end], "signature": pattern.pattern}
    return None


def _commands(conn, detections) -> list:
    groups = {}
    hosts_map = parsers.analyst_hosts(database.get_source_notes(conn))
    for d in detections:
        if not d["rule"].startswith("R8-"):
            continue
        g = groups.setdefault((d["mitre"], d["title"]), {
            "mitre": d["mitre"], "title": d["title"], "severity": d["severity"], "ids": set()})
        if SEVERITY_RANK.get(d["severity"], 0) > SEVERITY_RANK.get(g["severity"], 0):
            g["severity"] = d["severity"]
        g["ids"] |= set(d["event_ids"])

    rows = []
    for g in groups.values():
        hits = []
        for e in _events(conn, sorted(g["ids"])):
            details = parsers.details_from_raw(e["log_format"], e["raw_log"])
            match = _command_match(e, details, g["mitre"], g["title"])
            if match:
                host = parsers.host_for(e["source_file"], details, hosts_map)
                hits.append({"id": e["id"], "time": e["timestamp_utc"], "user": e["username"],
                             "host": host, "source_file": os.path.basename(e["source_file"]), **match})
        if not hits:
            continue
        rows.append({
            "mitre": g["mitre"], "title": g["title"], "severity": g["severity"], "count": len(hits),
            "hosts": sorted({h["host"] for h in hits if h["host"]}),
            "users": sorted({h["user"] for h in hits if h["user"]}),
            "examples": _pick(hits, lambda h: (h["host"], h["user"], _matched(h))),
        })
    rows.sort(key=lambda r: (-SEVERITY_RANK.get(r["severity"], 0), -r["count"], r["mitre"]))
    return rows


# One plain-English line per web signature, shown next to its bar.
PATTERN_HELP = {
    "webshell": "A script called with cmd= / exec=, a known shell name, or a script inside an uploads or images folder",
    "log4shell": "A ${jndi:...} lookup (also disguised ones), in the URL or the User-Agent",
    "sqli": "UNION SELECT, ' OR 1=1, SLEEP(), WAITFOR DELAY, DROP or information_schema",
    "lfi": "../ , /etc/passwd, php://, file:// or /proc/self/",
    "cmdi": "; | && or ` followed by a shell command (cat, id, whoami, wget, curl, bash...) or $( )",
    "xss": "<script, javascript:, onerror= / onload= or document.cookie",
}


def signature_hits(conn) -> dict:
    """Everything the Signature hits panel shows, from the R5 and R8 alerts already stored."""
    detections = database.get_detections(conn)
    web, ips = _web(conn, detections)
    commands = _commands(conn, detections)
    return {
        "totals": {"web_hits": sum(r["total"] for r in web),
                   "answered": sum(r["answered"] for r in web),
                   "ips": len(ips),
                   "command_hits": sum(r["count"] for r in commands)},
        "checked": {"web": len(parsers.ATTACK_PATTERNS),
                    "commands": len(detect.SENSITIVE_COMMANDS) + len(detect.SENSITIVE_EVENTS)},
        "web": web,
        "commands": commands,
    }

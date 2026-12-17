#!/usr/bin/env python3
"""
syslogd.py - a tiny syslog daemon for the lab servers (stands in for rsyslog).

It listens on /dev/log, as rsyslog does, and writes the classic Debian auth.log format:

    Dec 11 13:32:40 bastion sshd[120]: Accepted password for deploy from 203.0.113.66 port 40100 ssh2

The time written is the server's LOCAL time (its TZ), with no year and no zone - exactly the
ambiguity a real auth.log has. CLOCK_OFFSET_SECONDS makes this server's clock wrong on purpose
(db01 runs 180 s slow) so the investigation has a clock error to find. The Live Lab page can change it
while the lab runs: it writes the new offset into OFFSET_FILE, which is re-read every second.

Every CHECK_EVERY seconds it also runs a check-only clock comparison (like `chronyd -Q`) and logs
what chronyd prints in that mode: "System clock wrong by N seconds (ignored)". The clock is measured,
not corrected, so every line this server writes keeps the error. That line is the evidence ARIXA's
clock check reads.
"""
import os
import re
import socket
import time

LOG = "/var/log/auth.log"
OFFSET_FILE = "/tmp/arixa_clock_offset"   # written by the Live Lab page (labctl.set_clock)
OFFSET_LIMIT = 3600
START_OFFSET = float(os.environ.get("CLOCK_OFFSET_SECONDS", "0"))
CHECK_EVERY = int(os.environ.get("CLOCK_CHECK_EVERY", "120"))
HOST = os.environ.get("LAB_HOST") or socket.gethostname()
FACILITIES_FOR_AUTH = {4, 10}          # auth, authpriv
MSG = re.compile(rb"^<(\d+)>(?:[A-Z][a-z]{2} [ \d]\d \d\d:\d\d:\d\d )?(.*)$", re.S)


_offset = {"value": START_OFFSET, "mtime": None, "checked": 0.0}


def offset() -> float:
    """This server's clock error in seconds (+ = fast). The file wins over the start value once it exists."""
    now = time.monotonic()
    if now - _offset["checked"] >= 1.0:
        _offset["checked"] = now
        try:
            mtime = os.stat(OFFSET_FILE).st_mtime
            if mtime != _offset["mtime"]:
                _offset["mtime"] = mtime
                with open(OFFSET_FILE, encoding="utf-8") as f:
                    value = float(f.read().strip())
                if abs(value) <= OFFSET_LIMIT:
                    _offset["value"] = value
        except (OSError, ValueError):
            pass
    return _offset["value"]


def stamp() -> str:
    t = time.localtime(time.time() + offset())
    return time.strftime("%b ", t) + f"{t.tm_mday:2d}" + time.strftime(" %H:%M:%S", t)


def write(text: str):
    with open(LOG, "a", encoding="utf-8") as f:
        f.write(f"{stamp()} {HOST} {text}\n")


def clock_check(changed: bool = False):
    """Log what `chronyd -Q` prints. A clock that was just changed is measured at once, even when it is
    now right, so the log shows the change."""
    off = offset()
    if abs(off) >= 1 or changed:
        # chronyd: "wrong by +N" means N seconds must be ADDED to this clock.
        write(f"chronyd[61]: System clock wrong by {-off + 0.000412:.6f} seconds (ignored)")


def main():
    try:
        os.unlink("/dev/log")
    except OSError:
        pass
    sock = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM)
    sock.bind("/dev/log")
    os.chmod("/dev/log", 0o666)
    open(LOG, "a").close()
    if not os.path.exists(OFFSET_FILE):     # kept across a container restart: a changed clock stays changed
        with open(OFFSET_FILE, "w", encoding="utf-8") as f:
            f.write(f"{START_OFFSET:g}\n")
    write("syslogd[1]: started (lab syslog, classic auth.log format)")
    last, measured = 0.0, offset()
    sock.settimeout(1.0)
    while True:
        changed = offset() != measured
        if changed or (CHECK_EVERY and time.time() - last >= CHECK_EVERY):
            clock_check(changed)
            last, measured = time.time(), offset()
        try:
            data = sock.recv(8192)
        except socket.timeout:
            continue
        m = MSG.match(data)
        if not m:
            continue
        if int(m.group(1)) >> 3 not in FACILITIES_FOR_AUTH:
            continue
        write(m.group(2).decode("utf-8", "replace").strip().replace("\n", " "))


if __name__ == "__main__":
    main()

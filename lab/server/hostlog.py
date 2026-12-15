#!/usr/bin/env python3
"""
hostlog.py - what auditd and the UFW firewall would log on web01, for the lab.

A real server with auditd (execve rule) and UFW logging writes, through syslog, a line for every
program started and every new outbound connection. Docker containers cannot run auditd, so this
script writes those same lines, in the same formats, for what happens on this web server:

  * a request to the planted web shell (".php?cmd=...")  -> www-data starts sh, then the command
  * a POST to /api/v2/... (the lab's "unknown bug")      -> www-data starts sh, curl and python3,
                                                            then the box calls out to an outside address
  * every minute, cron (root) runs logrotate, and every few minutes the box contacts its package
    mirror, so ARIXA has normal activity to compare against

Lines go to /var/log/syslog in the classic Debian format, in this server's local time, like syslogd.py.
"""
import os
import random
import re
import time
from urllib.parse import unquote_plus

from syslogd import HOST, stamp       # same clock (and the same deliberate clock error) as auth.log

LOG = "/var/log/syslog"
ACCESS = "/var/log/nginx/access.log"
ME = os.environ.get("LAB_ADDR", "203.0.113.10")
MIRROR = "192.0.2.80"                 # TEST-NET-1: looks external, is never routed anywhere real
REQUEST = re.compile(r'"(?P<method>[A-Z]+) (?P<path>\S+) [^"]*" (?P<status>\d{3}) ')
EXE = {"sh": "/usr/bin/dash", "bash": "/usr/bin/bash", "id": "/usr/bin/id", "whoami": "/usr/bin/whoami",
       "uname": "/usr/bin/uname", "cat": "/usr/bin/cat", "ls": "/usr/bin/ls", "curl": "/usr/bin/curl",
       "python3": "/usr/bin/python3.11", "logrotate": "/usr/sbin/logrotate"}
serial = random.randint(1000, 9000)
pid = random.randint(2000, 9000)


def write(text: str):
    with open(LOG, "a", encoding="utf-8") as f:
        f.write(f"{stamp()} {HOST} {text}\n")


def execve(comm: str, user: str, ppid: int):
    """One auditd SYSCALL record for a successful execve, as audisp-syslog forwards it."""
    global serial, pid
    serial += 1
    pid += random.randint(1, 7)
    uid = {"root": 0, "www-data": 33}[user]
    write(f"audisp-syslog: type=SYSCALL msg=audit({time.time():.3f}:{serial}): arch=c000003e syscall=59 "
          f"success=yes exit=0 ppid={ppid} pid={pid} auid=4294967295 uid={uid} gid={uid} euid={uid} "
          f'tty=(none) ses=4294967295 comm="{comm}" exe="{EXE.get(comm, "/usr/bin/" + comm)}" key="exec" '
          f'ARCH=x86_64 SYSCALL=execve AUID="unset" UID="{user}" GID="{user}" EUID="{user}"')
    return pid


def outbound(dst: str, port: int):
    """One UFW log line for a new outbound TCP connection from this server."""
    write(f"kernel: [{time.monotonic():12.6f}] [UFW AUDIT] IN= OUT=eth0 SRC={ME} DST={dst} LEN=60 TOS=0x00 "
          f"PREC=0x00 TTL=64 ID={random.randint(1, 65535)} DF PROTO=TCP SPT={random.randint(32768, 60999)} "
          f"DPT={port} WINDOW=64240 RES=0x00 SYN URGP=0")


def on_request(method: str, path: str, status: str):
    if not status.startswith("2"):
        return
    m = re.search(r"\.php\?(?:[^#]*&)?cmd=([^&\s]+)", path)
    if m:                                         # the web shell: php runs the command through sh
        shell = execve("sh", "www-data", 812)
        command = unquote_plus(m.group(1)).split()
        if command:
            execve(os.path.basename(command[0]), "www-data", shell)
        return
    if method == "POST" and path.startswith("/api/v2/"):
        # The lab's "unknown bug": the report renderer passes input to a shell. Nothing in the
        # request matches a known attack pattern, but what it does next is visible.
        shell = execve("sh", "www-data", 812)
        time.sleep(0.4)
        execve("curl", "www-data", shell)         # fetch the second stage
        time.sleep(0.3)
        execve("python3", "www-data", shell)      # run it: a reverse shell
        time.sleep(1.5)
        outbound(f"198.51.100.{random.randint(10, 250)}", random.choice([4444, 8443, 9001]))


def follow():
    while not os.path.exists(ACCESS):
        time.sleep(0.5)
    f = open(ACCESS, encoding="utf-8", errors="replace")
    f.seek(0, os.SEEK_END)
    last_cron = last_mirror = 0.0
    while True:
        now = time.time()
        if now - last_cron >= 60:                 # cron: root runs logrotate through sh
            execve("logrotate", "root", execve("sh", "root", 1))
            last_cron = now
        if now - last_mirror >= 240:              # package updates check
            outbound(MIRROR, 443)
            last_mirror = now
        line = f.readline()
        if not line:
            if os.path.getsize(ACCESS) < f.tell():  # truncated
                f.seek(0)
            time.sleep(0.2)
            continue
        m = REQUEST.search(line)
        if m:
            on_request(m["method"], m["path"], m["status"])


if __name__ == "__main__":
    open(LOG, "a").close()
    follow()

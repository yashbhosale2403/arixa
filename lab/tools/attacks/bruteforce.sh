#!/bin/sh
# A flood of failed SSH logins against the bastion from one address (T1110). Never gets in.
# Walks through the account types an attacker usually tries, newest-looking first.
STEP_TOTAL=5; . /lab/attacks/lib.sh
use_ip
step "Trying the superuser account"
guess bastion root
step "Trying common admin accounts"
guess bastion admin administrator sysadmin
step "Trying service and deployment accounts"
guess bastion deploy jenkins ansible gitlab-runner
step "Trying database and application accounts"
guess bastion oracle postgres mysql git www-data
step "One last burst against the whole list"
guess bastion root admin deploy oracle postgres
say "locked out: no valid password found after the run"
done_attack "brute force finished"

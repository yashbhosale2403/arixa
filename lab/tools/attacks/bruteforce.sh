#!/bin/sh
# A flood of failed SSH logins against the bastion from one address (T1110). Never gets in.
STEP_TOTAL=1; . /lab/attacks/lib.sh
use_ip
step "Hammering bastion with wrong SSH passwords"
guess bastion root admin deploy oracle postgres git jenkins
say "locked out: no valid password found"
done_attack "brute force finished"

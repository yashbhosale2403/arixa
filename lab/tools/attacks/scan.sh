#!/bin/sh
# Reconnaissance: fingerprint web01 and probe for hidden files, backups and admin pages (T1595).
STEP_TOTAL=1; . /lab/attacks/lib.sh
use_ip
AGENT="Mozilla/5.0 (compatible; Nikto/2.5.0)"
step "Mapping web01: hidden files, backups and admin pages"
found=0
for p in $(pick "$(by_level 10 18 28)" robots.txt sitemap.xml .env .git/config .git/HEAD admin/ login.php \
          wp-login.php backup.zip backup.tar.gz config.old config.php.bak db.sql dump.sql phpmyadmin/ \
          server-status .htpasswd old/ test/ staging/ .svn/entries web.config.bak id_rsa secret.txt \
          api/ api/v1/users console/ actuator/env .DS_Store); do
    code=$(get "/$p"); [ "$code" = 200 ] && { say "GET /$p -> 200 (found)"; found=$((found + 1)); }
    sleep 0.$(rand 1 4)
done
say "scan complete: $found interesting responses"
done_attack "reconnaissance finished"

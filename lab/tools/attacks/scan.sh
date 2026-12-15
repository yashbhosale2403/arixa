#!/bin/sh
# Reconnaissance against web01 (T1595): fingerprint the server, then probe for hidden files,
# admin pages and exposed config/API endpoints. web01 is the only host an outsider can reach.
STEP_TOTAL=5; . /lab/attacks/lib.sh
use_ip
AGENT="Mozilla/5.0 (compatible; Nikto/2.5.0)"
found=0
try() { code=$(get "/$1"); [ "$code" = 200 ] && { say "GET /$1 -> 200 (found)"; found=$((found + 1)); } || say "GET /$1 -> $code"; sleep 0.$(rand 1 4); }

step "Fingerprinting web01 (home page, server banner, robots)"
for p in "" index.html robots.txt sitemap.xml favicon.ico; do try "$p"; done

step "Probing for hidden files and source-control leaks"
for p in $(pick "$(by_level 3 5 8)" .env .git/config .git/HEAD .svn/entries .DS_Store web.config.bak config.php.bak); do try "$p"; done

step "Probing for backups and database dumps"
for p in $(pick "$(by_level 3 5 8)" backup.zip backup.tar.gz config.old db.sql dump.sql old/ test/ staging/); do try "$p"; done

step "Probing for admin portals and login pages"
for p in $(pick "$(by_level 2 4 6)" admin/ login.php wp-login.php phpmyadmin/ console/ server-status .htpasswd); do try "$p"; done

step "Probing for exposed APIs and management endpoints"
for p in $(pick "$(by_level 2 4 6)" api/ api/v1/users actuator/env actuator/health metrics/ id_rsa secret.txt); do try "$p"; done
say "scan complete: $found interesting responses out of the paths tried"
done_attack "reconnaissance finished"

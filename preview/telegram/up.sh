#!/bin/sh
# A pretend Telegram with the real service beside a stand of preview/queue. up.sh DIR, the folder that preview/queue/up.sh made
set -e
here=$(cd "$(dirname "$0")" && pwd); env=$(cd "$1" && pwd)/stand.env; env=$(cygpath -m "$env" 2>/dev/null || echo "$env"); cd "$here/../queue"; export MSYS_NO_PATHCONV=1
dc() { docker compose --env-file "$env" -f compose.yml -f ../telegram/compose.yml "$@"; }
dc stop work telegram 2>/dev/null || true
dc exec -T -u www-data web php /repo/preview/telegram/seed.php
dc run --rm -T --no-deps --user 0 --entrypoint sh telegram -c 'mkdir -p /spool/in /spool/out; rm -f /spool/in/* /spool/out/* /spool/*.json; chown -R 33:33 /spool'
dc up -d --no-deps work telegram

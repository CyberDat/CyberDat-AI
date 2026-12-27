#!/bin/sh
# The queue with the plugin of a commit (default: the one on staging before this package) at http://127.0.0.1:8099.
#   up.sh NEW_DIR [COMMIT]      NEW_DIR gets the plugins, so that the package can be installed there and taken back
set -e
here=$(cd "$(dirname "$0")" && pwd); root=$(cd "$here/../.." && pwd); dir=$1; commit=${2:-a0799a89b8198d860765c11755b596fc9bdd6d19}
[ -n "$dir" ] && [ ! -e "$dir" ] || { echo 'a new directory is needed'; exit 1; }
mkdir -p "$dir"; git -C "$root" -c core.autocrlf=false archive "$commit" wp-content/plugins/cyberdat-content wp-content/plugins/cyberdat-research | tar -xf - -C "$dir" --strip-components=2
sed -i 's/^function cdra_staging(){.*$/function cdra_staging(){return true;}/' "$dir/cyberdat-research/cyberdat-research.php"
[ -z "$C2_VENDOR" ] || cp -r "$C2_VENDOR" "$dir/cyberdat-content/vendor"
printf 'QUEUE_PLUGINS=%s\nCD_LOCAL_PASSWORD=%s\n' "$(cygpath -m "$dir" 2>/dev/null || echo "$dir")" "$(openssl rand -hex 16)" > "$dir/stand.env"
export MSYS_NO_PATHCONV=1
dir=$(cd "$dir" && pwd); dir=$(cygpath -m "$dir" 2>/dev/null || echo "$dir"); cd "$here"; docker compose --env-file "$dir/stand.env" up -d --wait db web
docker compose --env-file "$dir/stand.env" exec -T web sh -c 'mkdir -p /etc/cyberdat-staging /var/lib/cyberdat-staging/content-c2; chown -R www-data:www-data /var/lib/cyberdat-staging'
wp() { docker compose --env-file "$dir/stand.env" run --rm -T cli wp "$@"; }
wp core install --url=http://127.0.0.1:8099 --title='Queue stand' --admin_user=owner --admin_email=owner@example.com --admin_password="$(openssl rand -hex 16)" --skip-email
wp theme activate cyberdat; wp plugin activate cyberdat-research cyberdat-content; docker compose --env-file "$dir/stand.env" exec -T -u www-data web php /repo/preview/queue/seed.php

#!/usr/bin/env bash
# Runs inside the cli container.
set -euo pipefail
cd /var/www/html
wp core is-installed 2>/dev/null || wp core install --url=http://127.0.0.1:${CD_LOCAL_PORT:-8096} --title=CyberDat --admin_user=local --admin_password="$WORDPRESS_DB_PASSWORD" --admin_email=local@example.invalid --skip-email
wp theme activate cyberdat
wp option update blog_public 0
wp rewrite structure '/%postname%/'
wp option update category_base topics
wp eval-file /preview/local/seed.php
wp eval-file /preview/local/analytics-db.php
wp eval-file /preview/local/seed-cvss-post.php
wp plugin activate cyberdat-ai-news
wp eval-file /preview/local/seed-ai-news.php
wp --user=local eval-file /legal-pages/pages.php apply "$(mktemp -d)/old.json"
wp rewrite flush
echo "Ready: http://127.0.0.1:${CD_LOCAL_PORT:-8096}/"

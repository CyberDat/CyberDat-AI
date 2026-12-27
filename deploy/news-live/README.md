# News address and feed repair (theme 1.7.1)

Staging only, owner approval required. Base: exactly
`131f1e6612c7eec227cc9c604203db5049dfbd60` (News theme 1.7.0 and analytics 2.2.0).
Only the five theme files in manifest.json are changed. No plugin, database,
menu, option, category, cron or rewrite flush operation.

The root /news/ and its numbered pages precede a WordPress category called
news, including a site with no category base. The existing feed, AI archive,
topic and article rules remain. The root heading and SEO title say News.
NVD signals require High/Critical and a complete supported clause. Names
lose repeated tokens and matching technical slugs; git ranges are not product
versions. Missing sentence spaces are handled. Unclear fragments are omitted.
The records dialog prints a CVE only once.

## Check, install, roll back

Run in deploy/news-live of an exact clean checkout. Before installing, back up
the theme and record all its SHA256 hashes. Do not install 12:15–13:00 Europe/Berlin
or while C2 is claimed. Preserve noindex and staging authentication.

```
python3 news_package.py check --site /var/www/cyberdat-staging/public
# expected: 5 original; five not touched: same. CHANGED or DIFFERS: STOP.
python3 news_package.py apply --site /var/www/cyberdat-staging/public --backup /new/backup/package
python3 news_package.py check --site /var/www/cyberdat-staging/public
# expected: 5 installed; five not touched: same
python3 news_package.py rollback --site /var/www/cyberdat-staging/public --backup /same/backup/package
```

Apply refuses drift; do not force. Reload the staging PHP pool if OPcache does
not validate timestamps, or invalidate the changed PHP paths. Compare the full
theme and analytics inventories: only these five theme files may change. Check
new PHP errors. HTTP 500 or a new fatal: roll back immediately with the same
backup. No page-cache component was installed on the approved base.

Verify /news/ inside real WordPress, not just its unauthenticated 401 response:
matched query editorial_format=news, taxonomy template taxonomy-editorial_format-news.php,
heading/title News. Read-only execution must block SQL writes and cron. Do not
flush rewrites. Also check pagination, /news/feed/, /ai-news/, /news/cybersecurity/
and a normal article; no redirect loops. The owner checks authenticated UI.

## Tests

`node tests/news-live.test.cjs` runs pure PHP route/category precedence tests,
feed/name/severity/sentence tests, CVE display tests, and package apply/rollback
on a disposable copy. The normal fast-tests workflow runs this too.
For at least 100 real NVD records exported by SELECT only, use
`php tests/news-nvd-private.php /path/to/checkout /private/nvd.json`.
The private JSON contains arrays with id, severity and Research payload
(original_title, summary, cve_ids, source_id). Never commit inputs or results.

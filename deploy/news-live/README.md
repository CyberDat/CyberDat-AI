# Text of an article in the Content Queue — theme 1.7.4

Staging only; owner approval required. Base exactly `1ae22398a712a54cb4290aeab3b4d4881c6b6dac` (theme 1.7.3). Two theme paths in manifest.json
change: `assets/css/article-v3.css` and the version in `style.css`. WordPress gives `p`, `li` and `dd` of its admin pages 13px and margins
of their own; inside an article of the Content Queue they now take the size of the article, as on the site. The rule is bound to
`.wp-admin`: no page of the site changes. The queue also
gets the font of the text (Inter, the file is on the server already) and the dots of the lists. No plugin, table, menu, setting or cache.

```
python3 news_package.py check --site /var/www/cyberdat-staging/public
# expected: 2 original; five not touched: same. Drift: STOP.
python3 news_package.py apply --site /var/www/cyberdat-staging/public --backup /new/backup/package
python3 news_package.py check --site /var/www/cyberdat-staging/public
# expected: 2 installed; five not touched: same
python3 news_package.py rollback --site /var/www/cyberdat-staging/public --backup /same/backup/package
```

Run it in `deploy/news-live` of an exact clean checkout, not in the windows 06:15–07:00, 12:15–13:00 and 18:15–19:00 Europe/Berlin and not
while C2 is claimed. The plugin package `deploy/queue-rewrite` of the branch `feat/queue-rewrite` is independent of it; either may go first.
Look: Content Queue, any draft of document 8: the paragraphs are as large as in "Открыть предпросмотр".

---

# Fresh live feed text guards — theme 1.7.3

Staging only; owner approval required. Base exactly
`d39d0f91485c1e5def9094c907851de005ef9295` (theme 1.7.2).
Only two theme paths in manifest.json change. No plugin, Research table,
menu, setting, service, network gate, worker or rewrite change.

## Data and background update

Public pages and GET /signals only read a small private file, then apply the
existing cyberdat_signal_text rules. They never call cdta_records. Without a
good file, the original projection is used. Up to 12 newest NVD and eight
newest KEV/advisory rows are combined; either pool fills unused places, up to
20. CVEs are deduplicated with KEV priority, then source time orders the rows.
Source publication time is preserved; built_at is never a publication time.

The active theme registers the existing WP-CLI hook
`after_invoke:cyberdat-research`. Research sync/dispatch timers already run
these commands. After a successful command, a fresh Research revision is read.
An unchanged revision needs no heavy query. Otherwise the worker calls
cdta_records through cdta_filters for severity High and Critical,
sort=date_desc, at most 50 each. Both replies must match the same projection
revision. The existing analytics guard checks the Research ingestion lock.
Only understandable items are retained. Empty/failed/inconsistent refreshes
leave the previous file intact. No external source is fetched.

Cache: `/var/lib/cyberdat-staging/tmp/live-feed/nvd.json`, private directory
0700, files 0600, staging service user. This path is shared by the existing
Research sandbox and PHP-FPM, not under webroot. A nonblocking flock on
refresh.lock allows one refresh; publication uses an atomic rename. No cron,
transient, database setting or systemd change is needed. The last good file
has no artificial expiry. A stale Research revision makes the updating marker
false. A missing analytics plugin leaves the last cache or projection usable.

## Install / roll back

Run in deploy/news-live of an exact clean checkout. Before installing, verify
that the real Research launcher/CLI configuration loads the active theme and
that its existing sandbox and PHP-FPM can access the private cache directory.
If either is false, STOP: do not modify service settings to work around it.
Do not install 18:15–19:00 Europe/Berlin or while C2 is claimed.

```
python3 news_package.py check --site /var/www/cyberdat-staging/public
# expected: 2 original; five not touched: same. Drift: STOP.
python3 news_package.py apply --site /var/www/cyberdat-staging/public --backup /new/backup/package
python3 news_package.py check --site /var/www/cyberdat-staging/public
# expected: 2 installed; five not touched: same
python3 news_package.py rollback --site /var/www/cyberdat-staging/public --backup /same/backup/package
```

Back up the full theme and an existing cache, verify restore by SHA256, and
record full theme/plugin inventories. Invalidate changed PHP OPcache paths,
or reload only the staging pool if timestamps are disabled. HTTP 500 or a new
fatal: roll back immediately. Compare inventories; only these two paths
may differ. Header, logo, footer, map and tools remain byte-identical.

Prime once through the same WordPress/Research CLI configuration, without
running a Research sync: `WP_CLI::do_hook('after_invoke:cyberdat-research')`.
Wait for an active Research ingestion to finish if the adapter reports busy.
Verify the private cache under the PHP-FPM user. Then read 20 public feed rows
(source, source time, title) inside WordPress, without credentials or saves.
Measure full WordPress render of / and /news/ before and after (same harness,
multiple runs; report median and individual times). These are server-render
measurements, not browser LCP/INP.

## Tests

`node tests/news-live.test.cjs` runs synthetic PHP cache/lock/failure/no-plugin,
12+8/spare-slot/CVE/KEV/freshness/source-time tests, existing News checks,
and package check/apply/rollback on a disposable copy. It runs in normal CI.
All real source payloads, private cache files, inventories and runtime reports
stay outside git. Historical manifests retain both prior package layers.

The 1.7.3 delta only rejects incomplete causal clauses caused by splitting a
code identifier and rejects a resource/handler name followed by that/which as
a product. It never guesses a replacement name. The existing background
cache and refresh hook are unchanged; reading revalidates the cached rows.
The preceding private diagnostic confirmed that slow home aggregation comes
from the analytics plugin cdta_periods, also with projection-only input.
That plugin and its database/transient behavior are outside this theme delta.

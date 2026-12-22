# VPS liveness and ordinary contention

Owner decision, 22 December 2026. Staging only; no worker, protocol or fact-validation changes.

## Proven false-alert path

At 2026-12-20 14:00 UTC and 2026-12-21 18:30 UTC, import `tick` and `summary` started together. The summary exited after about 2–3 seconds with CAPACITY_UNAVAILABLE and null job/research identifiers; the import finished successfully at +8 seconds, and the next summary passed five minutes later. Both use the same zero-wait MariaDB advisory lock. This path does not depend on whether the PC is asleep. The ordinary lock result `0` is now `CDCA_C2_Auto_Busy`, a neutral skipped cycle, not an incident. SQL NULL/error, missing control, PID, storage and other actual infrastructure failures still raise incidents. Skipped cycles neither open a failure nor falsely recover an existing one.

## Wake monitor

The existing authenticated `/status` wake flag and configured Europe/Berlin windows are retained. The worker contract and protocol 2.5 are unchanged. Only VPS notification policy changes: the existing 12-minute contact window plus 15-minute reserve means deadlines 06:57, 12:57 and 18:57 for the default windows. Existing quiet hours defer the first notification to 07:00. No stale catch-up alarm is emitted between windows: evaluation/delivery expires five minutes after the deadline.

Authenticated status, claim, heartbeat and other successful worker actions count as contact. A current real, non-test processing lease or fresh heartbeat/contact suppresses an absence alarm. The watcher only SELECTs agents, waiting jobs and leases; it never claims, expires, refunds, requeues or changes a job. Wake scheduling can be disabled by the existing worker flag.

A missed-wake event contains window/date, last known heartbeat, last authenticated contact and waiting count. Heartbeats recorded before this release cannot be reconstructed: the message says unavailable and also supplies the existing last-contact timestamp. At most one absence alarm per worker in six hours; one recovery after an actually notified incident. A late first request does not create an immediate false miss/recovery pair.

The CLI watcher writes an atomic, bounded, sanitized `.wake-context.json` in the existing private alert spool. It contains hashes of worker IDs, timestamps, flags, lease expiry and counts only, no tokens, evidence or draft text. The Telegram sender checks that the context is fresh and the PC is still absent before sending, suppresses stale/context-free records, deduplicates across hour changes, and emits recovery only for a prior notified incident. The sender runs after a fresh watcher invocation. Missing/unavailable monitoring infrastructure is a real separate alert, not evidence that the PC is offline.

## Deployment and validation

Only staging plugin monitoring/import code, two Python runtime files and the staging wake/notification units are updated. The previously missing wake timer is installed; no Nginx/PHP-FPM/Research/publication scheduler or production change is needed. The fixed protected Telegram credential reader and sendMessage-only TLS transport are retained. Secrets are not part of backup output or reports.

Back up plugin/C2 tables, affected runtime and units, build metadata and notification state; verify restoration/hash/gzip before atomic installation. Preserve jobs #14–#19, their versions/decisions/images and test publication slots. Existing files/units can be restored independently without a full database restore. Validate the installed PHP-FPM UI, the read-only watcher and protected-data hashes; do not generate a real synthetic Telegram alarm during installation.

Offline tests cover sleep outside a window, grace, lease/fresh heartbeat, expired leases, six-hour suppression, one recovery, late arrival, DST/quiet hours, stale/missing context, untouched real infrastructure alerts and a genuinely contended SQL lock.

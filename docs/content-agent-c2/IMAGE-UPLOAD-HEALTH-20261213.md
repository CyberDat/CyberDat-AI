# Image runtime and notification fix —13December2026

Base fd463d7. No contract, facts, model, image-size or schema changes. The accepted text/version is immutable throughout this repair.

## Confirmed failure

The staging FPM pool already allowed the fixed PHP executable, its symlink targets and /dev/null. However each C2 Nginx location supplied PHP_ADMIN_VALUE with an older open_basedir, overriding the pool and excluding those files. Prepare only wrote its private manifest and succeeded. First PUT reached is_file/is_executable('/usr/bin/php'), returned CAPACITY_UNAVAILABLE and failed before decoding. The same FPM UID with the actual location override reproduces this failure; with the pool INI the synthetic sanitizer passes. Directory0700, owner, lock, temp write/fsync, SELinux/AppArmor restrictions were not the cause. No global pool change is required.

The image API had a separate catch path that did not enqueue infrastructure alerts. Moreover the notifier could not traverse /var/lib/cyberdat-staging and content-c2, both0700 owned by the application user. A direct send test did not test that spool traversal. Move only the bounded alert spool to /var/lib/cyberdat-c2-alerts (root:cyberdat-staging,2770); monitor is already a staging-group member. Keep all private data ancestors/illustrations0700 and the sole Telegram env0600. Update the two existing C2 service ReadWritePaths and sender/canary paths together; do not change Research/map/recovery timers or the credential file.

ops/content-c2/image_runtime.py renders the existing snippet: all10 C2 locations receive only the new spool path; only4 illustrations locations additionally receive /usr/bin/php, /usr/bin/php8.4, /etc/alternatives/php and /dev/null. Other paths, methods, body/rate limits, Basic Auth and unrelated locations remain unchanged. Reject unexpected location inventory. No broad directory such as /usr/bin is allowed; do not disable open_basedir or enable other functions. Pool and production files remain unchanged.

## Runtime behavior

Image health runs before prepare, using the actual service UID/INI. It checks canonical non-symlink root, owner/mode0700, lock, exclusive temporary write/fsync/rename/readback/cleanup, then synthetic PNG hero and lossless WEBP social through the same bounded sanitizer. Only self-generated probe metadata is stripped; worker bytes still undergo all existing metadata/MIME/hash/dimension/size checks. The daily CLI canary also checks image health at startup; CLI cannot prove a Nginx override, so deployment repeats health under each real FastCGI image-location INI.

A confirmed image storage/codec failure after worker authentication/scope becomes SYSTEM_ERROR503 with field /illustrations and Retry-After. Persist an image_system_error phase marker/audit only when job/version/worker/key ownership was verified. The accepted text stays draft_ready/in_review, its version, document, revision and attempts are not replaced or refunded. If the manifest root is unreadable before safe association, send a global alert with job0 rather than guessing a job. Unknown/unprivileged input cannot mutate a job or trigger the privileged phase path. Ordinary invalid pixels, size, hash, metadata, expired tickets and rate limits retain their rejection semantics.

A successful health-backed prepare, PUT or verified commit clears only that image phase marker and records recovery. Status polling alone cannot clear it. Worker retries existing rendered bytes; no text regeneration or extra claim is needed. Expired batch tickets retain their normal410 behavior and need a new prepare, not an extended TTL or edited manifest.

## Required installation gate

Back up plugin, Content tables, existing private image manifests and Nginx snippet/support units; never back up or print Telegram credentials. Candidate SHA256 → lint/tests → atomic plugin replacement. Render/test Nginx, reload, wait for old workers to drain. Stop/reconfigure only the C2 notifier during the bounded spool migration; preserve every queued bounded alert. Update root-owned ops scripts/units; daemon-reload. Keep the existing secret untouched.

Run health via the private FPM socket with PHP_ADMIN_VALUE read from each installed image location, not only CLI/pool defaults. A missing/unwritable root, bad lock/temp/rename or codec failure fails installation. Probe PHP is outside webroot and removed. Also prove unrelated filesystem paths and the Telegram secret remain denied to FPM. Then enqueue one clearly synthetic health-check event from FPM and drain it via the actual notifier service; removal occurs only on Telegram acknowledgement. Check the original8 timers, two existing C2 timers, protected hashes, site/map read-only and accepted #14/version1 unchanged. No real batch or rendered background is fabricated for #14.

Rollback restores plugin/snippet/ops/units and bounded spool location if a required gate fails; no full DB restore and no accepted-text mutation. Close the one-use sudo scope afterward.

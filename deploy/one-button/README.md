# One button in the Content Queue — one installation package

For Codex. Staging only, and **the installation needs the owner's word**. It changes the plugin `cyberdat-content` and nothing else.
It installs on 5edbb307e1e915c5979a6070d3fee44679ced55d, the state after the package `source-changed`. Anything else is reported as
`CHANGED` and nothing is written.

Two separate steps, each with its own word of the owner: **A** the files, **B** the timer and publication itself. After A alone nothing goes out by
itself: while publication is off, the button says «Утвердить (публикация выключена)».

## What is new

* **One button** on the card of a ready article, Cybersecurity and AI News: «Утвердить, выйдет сегодня в 17:00» with the next free time. One press
  approves the cover, approves the article and takes the time, in one transaction, from Draft Ready or In Review. Version, text hash and cover signature
  come with the form: if any of them changed, nothing is approved and the card says «Статья обновилась, посмотрите ещё раз.» A second press shows what is done.
* **The first background stands by itself** as soon as the worker has sent its pictures. A press on another picture builds the cover at once. A cover
  that cannot be built says why and offers the field for the line. Backgrounds chosen before are not touched. A draft that was there before this
  package and has no background needs one press on a picture.
* **After the press**: «Выйдет …», «Опубликовать сейчас» (any approved article), «Отменить» (a draft again, its time is free). Then «Вышла …» with the address.
* **«Отклонить»** with the reasons there were. Everything else of the card is under «Подробности».

The checks of source, facts, hashes, cover, nonce and rights, one time for one article, the fence against publishing through WordPress, the C2 contract
(`70e39a72eb7abb68`), the worker and the theme did not change. No new table, no new address. Test reservations have no buttons and stay refused.

## A. Install the files

Not while a C2 job is claimed: the PC writes from 00:00 to 10:00 Europe/Berlin.

```sh
git init -q one-button && cd one-button
git fetch -q --depth 1 https://github.com/CyberDat/CyberDat-AI.git <commit> && git -c core.autocrlf=false checkout -q FETCH_HEAD
git rev-parse HEAD                                                      # prints the same commit
python3 deploy/one-button/package.py check --site SITE                  # 13 known and 1 missing, no CHANGED
python3 deploy/one-button/package.py apply --site SITE --backup NEW_DIR # NEW_DIR must not exist yet
python3 deploy/one-button/package.py check --site SITE                  # 14 installed
```

Reload PHP-FPM if OPcache does not check timestamps. Open the Content Queue: a ready article shows cover, button, text, button. **Approve nothing**,
that is for the owner. Run the query of B1 before and after: jobs #14–#19 and the reservations #14 and #15 must be the same.

## B. The timer and publication

It is **not known from the repository** whether `cyberdat-content-publications.timer` is on staging. The units are in `ops/content-c2/`, and
`docs/content-agent-c2/PUBLICATION-SLOTS.md` was written before they were installed. Look first.

```sh
wp() { sudo -u cyberdat-staging /usr/bin/php /usr/local/libexec/cyberdat-c2/wp-cli.phar --path=/var/www/cyberdat-staging/public "$@"; }
```

**B1. What is there now (read only)**

```sh
systemctl list-timers --all 'cyberdat-content-publications*'
systemctl status cyberdat-content-publications.timer cyberdat-content-publications.service --no-pager
wp option get cdca_publication_enabled          # 1 = on; empty or "Could not get" = off
wp db query "SELECT j.id,j.status,j.revision,p.status AS publication,p.revision AS p_revision,FROM_UNIXTIME(p.scheduled_at) AS due,p.post_id,p.payload LIKE '%\"staging_test_only\":true%' AS test_only FROM wp_cdca_jobs j LEFT JOIN wp_cdca_publications p ON p.job_id=j.id WHERE j.id BETWEEN 14 AND 19 OR p.job_id IS NOT NULL"
```

* `Unit … could not be found` or an empty list: the timer is not installed, go on with B2. Listed with a NEXT time: it is installed, skip to B3.
* `wp_cdca_publications doesn't exist`: `wp --user=OWNER cyberdat-content publication-install` makes the table and leaves publication off.
* **Reservations that are due already.** Every row with `publication` = `scheduled`, `test_only` = 0 and `due` in the past goes out in the first minute
  after publication is on. Show such rows to the owner before B4. Rows with `test_only` = 1 (#14, #15) never go out.

**B2. Install the timer** (sudo, a separate word of the owner)

```sh
test -x /usr/bin/php && test -f /usr/local/libexec/cyberdat-c2/wp-cli.phar && test -d /var/lib/cyberdat-c2-alerts && echo paths ok
sudo install -o root -g root -m 0644 ops/content-c2/cyberdat-content-publications.service ops/content-c2/cyberdat-content-publications.timer /etc/systemd/system/
sudo systemd-analyze verify /etc/systemd/system/cyberdat-content-publications.service /etc/systemd/system/cyberdat-content-publications.timer
sudo systemctl daemon-reload
sudo systemctl enable --now cyberdat-content-publications.timer
```

**B3. Check it while publication is off**

```sh
systemctl list-timers 'cyberdat-content-publications*'                  # NEXT is less than a minute away
journalctl -u cyberdat-content-publications.service -n 20 --no-pager    # {"enabled":false,"published":[],"errors":[]} every minute, status 0
```

**B4. Turn publication on.** The owner does it: CyberDat → Publication schedule → Slot settings, both boxes, Save. The page then says
«Automatic publication: enabled», the journal `"enabled":true`, and the button on a card a time instead of «публикация выключена».
Articles approved before that moment are not queued: their cards say so and offer «Опубликовать сейчас» and «Отменить».

**B5. The first article.** After the owner's press the card says «Выйдет …». In that minute the journal has the job under `published`, the card says
«Вышла …», and the article is in News. A card with «таймер публикации не работает» means that its time is three minutes gone: look at B3.

## Take it back

Stop what publishes first, then the files.

1. Publication off: Slot settings, the first box off, Save; or `wp option update cdca_publication_enabled 0`. Reservations stay and wait.
   They are due at once when publication is turned on again after their time.
2. If the timer came with B2: `sudo systemctl disable --now cyberdat-content-publications.timer`, remove the two files from `/etc/systemd/system/`,
   `sudo systemctl daemon-reload`. A timer that was there before stays.
3. `python3 deploy/one-button/package.py rollback --site SITE --backup NEW_DIR`. The files are what they were, byte for byte.

Nothing in the database has to go back: backgrounds, covers, approvals and reservations made with the button are the same records as before, and the
older plugin reads them. Articles that are out stay out; only the owner takes one off the site. Never drop the table of the publications.

## For developers

`manifest.json` comes from git: `build.py`, and `build.py --check` in the tests. `tests/one-button-package.test.py` installs and rolls back on a copy,
`tests/content-c2-one-button.test.php` has every press and every refusal on a real WordPress with a database. The local stand:
`preview/queue/README.md`, `QUEUE_SEED=seed-one-button.php`.

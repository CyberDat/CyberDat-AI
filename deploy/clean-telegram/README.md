# Clean Telegram, backgrounds to choose from, a table of versions without gaps — one installation package

For Codex. Staging only, and **the installation needs the owner's word**. By the package: files of the plugin `cyberdat-content` (two of them new,
`includes/telegram/picture.php` and `includes/version-gaps.php`) and two styles of the theme `cyberdat` (1.11.1). By hand: one file of the Telegram service.
It installs on c213523b8694ada193eff2daeab670f6e3d0efa2, that is after both `section-headers` and `queue-order`. Anything else is reported as `CHANGED`
and nothing is written. No table, no new service, no setting to make. The worker on the PC stays as it is, the contract hash stays 70e39a72eb7abb68.

## What is new

1. **The chat holds what waits for the owner and nothing else.**
   * Approved or refused, in Telegram or on the site: cover and text of the article go within seconds.
   * All approved articles together are one message, «Утверждено», with a line each in the order they come out and a button «Отменить #NNN» each. After an
     approval the message moves to the end of the chat, without a sound; when an article comes out, its line goes where the message stands. No approved article, no message.
   * «Отменить» brings the article back whole: cover, text, buttons. An approved article that did not come out returns with the reason, with a sound.
   * «Написать заново»: its messages go, the new version comes by itself when it is ready.
   * What the owner deleted in the chat is not sent again; the article waits on the site. A lost answer of Telegram still makes no second copy.
   * Telegram lets a bot delete a message for 48 hours. An older one becomes one line without buttons.
   * Once after the installation the same is done with what has piled up. Only numbers of messages this service sent itself are used; the messages of the PC and of people are not touched.
2. **Backgrounds.** Under the cover, in the same picture, a row of up to four small backgrounds with numbers, and buttons «1 ✓» «2» «3» «4». Another number draws the
   cover on that background and changes the picture in the same message. Nothing has to be pressed; the approval is one button as before. One background: no row.
3. **The table of versions** («Who is affected»). A branch of the CVE record without a fix is no longer dropped; a row of a bulletin that stands for several CVEs is read;
   releases named in the title of a bulletin are taken; when the sources contradict each other, the row says so. What was approved before the installation and what is published keep their table:
   the day is kept in the option `cdca_version_rules_since`, written by itself. New lines from the sources need a new import, which «Написать заново» makes.
4. **A correction on the site** shows in Telegram: «Исправлено мест: 2», and the corrected places in their new English words with the mark «исправлено». The rest stays in Russian.
5. On `/news/ai/` with a single story the tabs stand on the right as on the other pages. In «После написания источник обновился» an alert of CISA is called «Объявление CISA».

## Install

Not while a message is on its way (`/var/lib/cyberdat-c2-telegram/out` is empty).

```sh
git init -q clean-telegram && cd clean-telegram
git fetch -q --depth 1 https://github.com/CyberDat/CyberDat-AI.git <commit> && git -c core.autocrlf=false checkout -q FETCH_HEAD
git rev-parse HEAD                                                         # prints the same commit
python3 deploy/clean-telegram/package.py check --site SITE                  # 15 known, 2 missing (the new files), no CHANGED
python3 deploy/clean-telegram/package.py apply --site SITE --backup NEW_DIR # NEW_DIR must not exist yet
python3 deploy/clean-telegram/package.py check --site SITE                  # 17 installed
```

Reload PHP-FPM if OPcache does not check timestamps, and `sudo systemctl restart cyberdat-content-telegram-work.service`, which holds the old code in memory.
Then the service, in this order, the plugin first:

```sh
F=/usr/local/libexec/cyberdat-c2/telegram_approval.py
sha256sum $F                                   # 36dce49c43431407f9a3f2a42f4cb2d56538a8287ed4fc546a8420cc2fbc2e9d, otherwise stop
sudo cp -p $F NEW_DIR/telegram_approval.py
sudo systemctl stop cyberdat-content-telegram.service
sudo install -o root -g root -m 0755 ops/content-c2/telegram_approval.py $F
sha256sum $F                                   # e1d8a93890398b850251fdf6a0411b82cb4df2b194d9096584cc062742fac9c2
sudo systemctl start cyberdat-content-telegram.service
```

Presses made in between wait at Telegram and are read afterwards.

## Check

* within a few minutes the chat is tidy: articles that are decided are gone or, when older than 48 hours, one line; «Утверждено» stands at the end if something is approved;
* an article that waits has its cover with the row of backgrounds, if it has more than one, and its buttons;
* `systemctl status cyberdat-content-telegram.service` is active, its journal says "listener: connected"; the PHP log has no line "CyberDat Telegram: job=... code=";
* `/news/`, `/news/cybersecurity/`, `/news/ai/`: the tabs stand in the same place (the address of the style has the new number 1.11.1);
* published articles look as before. Do not approve, refuse or delete anything for a check, the owner does that. Do not provoke a failure on the live bot.

## Take it back

```sh
python3 deploy/clean-telegram/package.py rollback --site SITE --backup NEW_DIR
sudo systemctl stop cyberdat-content-telegram.service
sudo install -o root -g root -m 0755 NEW_DIR/telegram_approval.py /usr/local/libexec/cyberdat-c2/telegram_approval.py
sudo systemctl start cyberdat-content-telegram.service
```

Then reload PHP-FPM and restart `cyberdat-content-telegram-work.service`. The files are what they were, byte for byte. The state of the service fits both versions, the option may stay. Messages that were deleted do not
come back: an approved article is then cancelled on the site, and the message «Утверждено» stays as it was until somebody deletes it. Files `k-*.json` in `in/` may be deleted.

## For developers

`manifest.json` comes from git: `build.py`, and `build.py --check` in the tests. `tests/clean-telegram-package.test.py` installs and rolls back on a copy and compares the two
sums above with git, `tests/content-c2-telegram-approval.test.php` has the chat, `tests/content-c2-telegram-approval.test.py` the service against a Telegram of its own,
`tests/content-c2-version-gaps.test.php`, `-cna` and `-bulletin-text` the versions.

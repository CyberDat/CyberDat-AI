# Content Queue in four groups; Telegram: no second cover — one installation package

For Codex. Staging only, and **the installation needs the owner's word**. Six files of the plugin `cyberdat-content` by the package (one of them new,
`includes/queue-list.php`), one file of the Telegram service by hand. An earlier build of this package (e849577) was never installed; this one replaces it. It installs on 9fb2e56dcb673053f66624e75d97ad34fa3d6707; the plugin is the same in b0f832599aa06d165fb19ad662454d763bb3bac7, so
`section-headers` may come before or after it. Anything else is reported as `CHANGED` and nothing is written. No table, no option, no setting, no new service.

## What is new

1. **Content Queue** has four groups, each under a heading with its number, counted for the chosen filter (All, Cybersecurity, AI):
   * «Ждут решения»: `draft_ready`, `in_review`; the newest text on top;
   * «В работе»: `selected`, `queued`, `processing`, `system_error`; the latest change on top;
   * «Утверждены, ждут выхода»: approved and not out; the next one on top, the ones without a time last. One that the timer could not publish stands here in red;
   * «Вышли и закрыты»: published, rejected, tests and test reservations; the latest on top.

   The groups are found at every look from the tables that are there; nothing is written. The last two groups are one line per article (number, title, what
   became of it); a press opens the whole card with all its buttons. A link with `job=NNN` finds the page and comes with the card open.
   After an approval or a refusal the owner stays at the top, at the next article that waits, with one line: «#470 утверждена, выйдет сегодня в 14:00 · Открыть».
   An error still leads to the card. «Назад» and «Дальше» are buttons with the number of the page, above and below the list, 20 cards per page.
2. **One cover per article in Telegram.** On 01.01.2027 at 03:15 the cover of #449 came twice. When the answer to `sendPhoto` was lost after Telegram had done its
   work (time-out, broken connection, 5xx), the service sent the same message again. Now it writes down what it is about to send, tells a request that
   never went out from one whose answer is missing, and in the second case looks for the message in the chat before it sends anything, also after a restart.
3. The same in the plugin: when one message of an article was refused or deleted in the chat, the article is told anew **and the messages that are still there go**.
   Before, the cover stayed and a second one came.

How the service looks for a message: Telegram has no list of messages for a bot, so the numbers behind the last known one are asked for, one a second, at
most 30. A picture: `editMessageCaption` with the same caption ("not modified" is the answer that counts). A text: a silent forwarded copy, which is deleted at
once; messages of the PC, which uses the same bot, are never changed. This happens only after a lost answer.

## Before: was it this?

The journal of that minute says it. The first line means a lost answer (point 2), the second a refused message (point 3):

```sh
sudo journalctl -u cyberdat-content-telegram --since '2027-01-01 03:10' --until '2027-01-01 03:25' --no-pager
# CyberDat Telegram sender: no connection, trying again.
# CyberDat Telegram: a message was refused, code 400.
```

Please tell the owner which one is there.

## Install

Not while a message is on its way (`/var/lib/cyberdat-c2-telegram/out` is empty).

```sh
git init -q queue-order && cd queue-order
git fetch -q --depth 1 https://github.com/CyberDat/CyberDat-AI.git <commit> && git -c core.autocrlf=false checkout -q FETCH_HEAD
git rev-parse HEAD                                                      # prints the same commit
python3 deploy/queue-order/package.py check --site SITE                  # 5 known, 1 missing (the new file), no CHANGED
python3 deploy/queue-order/package.py apply --site SITE --backup NEW_DIR # NEW_DIR must not exist yet
python3 deploy/queue-order/package.py check --site SITE                  # 6 installed
```

Reload PHP-FPM if OPcache does not check timestamps. Then the service:

```sh
F=/usr/local/libexec/cyberdat-c2/telegram_approval.py
sha256sum $F                                   # 4b11ff710e3793e60ec31789437b68367e43fff77172c24a8562c7668de85cba, otherwise stop
sudo cp -p $F NEW_DIR/telegram_approval.py
sudo systemctl stop cyberdat-content-telegram.service
sudo install -o root -g root -m 0755 ops/content-c2/telegram_approval.py $F
sha256sum $F                                   # 36dce49c43431407f9a3f2a42f4cb2d56538a8287ed4fc546a8420cc2fbc2e9d
sudo systemctl start cyberdat-content-telegram.service
```

Presses made in between wait at Telegram and are read afterwards.

## Check

* Content Queue: the headings of the groups with their numbers, the newest draft on top, approved and closed articles as lines that open; the filters and «Дальше» work;
* a link with the number of a published article, `admin.php?page=cyberdat-content&job=NNN`, opens its card. Do not approve or reject anything for a check, the owner does that;
* «✏️ Исправить» in a Telegram message opens the page with this card;
* `systemctl status cyberdat-content-telegram.service` is active, its journal says "listener: connected";
* the next article comes with one cover. Do not provoke a failure on the live bot; the tests do that against a Telegram of their own.

## Take it back

```sh
python3 deploy/queue-order/package.py rollback --site SITE --backup NEW_DIR
sudo systemctl stop cyberdat-content-telegram.service
sudo install -o root -g root -m 0755 NEW_DIR/telegram_approval.py /usr/local/libexec/cyberdat-c2/telegram_approval.py
sudo systemctl start cyberdat-content-telegram.service
```

Then reload PHP-FPM. The files are what they were, byte for byte. The state file of the service fits both versions.

## For developers

`manifest.json` comes from git: `build.py`, and `build.py --check` in the tests. `tests/queue-order-package.test.py` installs and rolls back on a copy and compares the two
sums above with git, `tests/content-c2-one-button.test.php` has the four groups, the links and the way after a decision, `tests/content-c2-telegram-approval.test.py` the lost answers.

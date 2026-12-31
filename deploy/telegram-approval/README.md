# Approval of an article in Telegram — one installation package

For Codex. Staging only, and **the installation needs the owner's word**. The package changes the plugin `cyberdat-content`. Beside it there are two
services of systemd and one Python file from `ops/content-c2/`, installed by hand in step B. It installs on
571bdc0652475afc9a39ee35e0f808d230d813e8, the state after the package `one-button`. Anything else is reported as `CHANGED` and nothing is written.

Three steps, each can be taken back alone: **A** the files, **B** tables and services, **C** the switch. Before C nothing is sent to anybody.

## What is new

* **A message about every article that is ready**: the cover with title and subtitle, «Коротко», the notes «Проверьте» and «Источник обновился», then
  the whole article in quotes that open on a press. In Russian as soon as the PC has sent its translation, in English with a note after 30 minutes
  without one. From 23:00 to 07:00 without a sound.
* **Buttons**: «✅ Выйдет в 17:00» with the real next time, «⚡ Сейчас», «✖️ Отклонить» with the reasons, «✏️ Исправить» (the card on the site). They call
  `CDCA_One_Button`, the code behind the card in the Content Queue. There is no second way to approve or to publish.
* **The chat shows what is true.** What the owner decides or corrects on the site is in the message within a minute, «Вышла» and the link too.
* The history of an article names such a press «владелец, Telegram».

## How it works

| part | who runs it | token | network |
| --- | --- | --- | --- |
| `cyberdat-content-telegram.service`, `telegram_approval.py` | `cyberdat-c2-monitor` | reads `/etc/cyberdat/c2-telegram.env` | outgoing to `api.telegram.org` only |
| `cyberdat-content-telegram-work.service`, WP-CLI | `cyberdat-staging` | cannot open that file | none (`AF_UNIX`) |

They exchange files in `/var/lib/cyberdat-c2-telegram`: `out/` what to send, `in/` presses and answers of Telegram, `alive` the last contact.
No webhook, no open port, no change of the network filter in WordPress. **Only this service calls `getUpdates`.** The other senders only send.

What protects it: a press counts only from the ID in `TELEGRAM_CHAT_ID` in the private chat with the bot, everything else is dropped without an answer;
there are no text commands. A button holds a random number; job, version, text hash, cover signature, revision and action are in the table
`tg_buttons`. If any of them changed, the button says «Статья обновилась» and does nothing. The press runs with the present rights of the owner's
WordPress user. Jobs #14–#19, test jobs and test reservations never come to Telegram, and a button for them is refused.

## A. Install the files

Not while a C2 job is claimed: the PC writes from 00:00 to 10:00 Europe/Berlin.

```sh
git init -q telegram-approval && cd telegram-approval
git fetch -q --depth 1 https://github.com/CyberDat/CyberDat-AI.git <commit> && git -c core.autocrlf=false checkout -q FETCH_HEAD
git rev-parse HEAD                                                             # prints the same commit
python3 deploy/telegram-approval/package.py check --site SITE                  # 4 known and 7 missing, no CHANGED
python3 deploy/telegram-approval/package.py apply --site SITE --backup NEW_DIR # NEW_DIR must not exist yet
python3 deploy/telegram-approval/package.py check --site SITE                  # 11 installed
```

Reload PHP-FPM if OPcache does not check timestamps. The site looks and works as before: without its tables the new part does nothing.

## B. Tables and services (sudo)

```sh
wp() { sudo -u cyberdat-staging /usr/bin/php /usr/local/libexec/cyberdat-c2/wp-cli.phar --path=/var/www/cyberdat-staging/public "$@"; }
```

**B1. Look first** (read only; do not print the secret file)

```sh
sudo stat -c '%U %a %s' /etc/cyberdat/c2-telegram.env                          # cyberdat-c2-monitor 600, not empty
sudo grep -cE '^TELEGRAM_CHAT_ID=[1-9][0-9]*$' /etc/cyberdat/c2-telegram.env   # 1 = a private chat; 0 = a group or empty: stop, tell the owner
id cyberdat-c2-monitor; php -m | grep -xE 'gd|dom|mysqli'                      # all three are there
systemctl list-units --all 'cyberdat-content-telegram*'                        # nothing yet
```

The bot must have no webhook, and no other program may call `getUpdates` with this token. On the PC nobody runs `c2worker telegram-chat` any more.

**B2. The folder, the file, the units**

```sh
sudo install -d -o cyberdat-staging -g cyberdat-staging -m 2770 /var/lib/cyberdat-c2-telegram /var/lib/cyberdat-c2-telegram/in /var/lib/cyberdat-c2-telegram/out
sudo install -o root -g root -m 0755 ops/content-c2/telegram_approval.py /usr/local/libexec/cyberdat-c2/
sudo install -o root -g root -m 0644 ops/content-c2/systemd/cyberdat-content-telegram.service ops/content-c2/systemd/cyberdat-content-telegram-work.service /etc/systemd/system/
sudo systemd-analyze verify /etc/systemd/system/cyberdat-content-telegram.service /etc/systemd/system/cyberdat-content-telegram-work.service
```

**B3. The tables and the owner.** OWNER is the WordPress user of the owner: the presses run with the rights of this user.

```sh
wp --user=OWNER cyberdat-content telegram-install      # tg_texts, tg_messages, tg_buttons; turns nothing on
```

**B4. Start both**

```sh
sudo systemctl daemon-reload
sudo systemctl enable --now cyberdat-content-telegram-work.service cyberdat-content-telegram.service
journalctl -u cyberdat-content-telegram.service -n 5 --no-pager                # «CyberDat Telegram listener: connected»
wp cyberdat-content telegram-status                    # enabled false, listener_seconds_ago below 60, waiting_to_be_sent 0
```

`the secret file is not in order`: owner, mode 0600 or a group chat. `listener: no connection, trying again` that stays: another program listens with this
token, or there is a webhook, or the token is wrong. The journal never shows the reason of Telegram, because its address holds the token.

## C. Turn it on

```sh
wp --user=OWNER cyberdat-content telegram-switch on
```

Drafts written before this moment come only with their translation, at most ten a night. New ones come as described above.

**Check.** The first message arrives after the next article, or after the first night with the new worker. **Press nothing**, that is for the owner. Compare the
query of `deploy/one-button/README.md`, B1, before and after: #14–#19 and the reservations #14 and #15 are the same, and none of them is in the chat.
After the owner's press: the card on the site says the same as the message, and the history of the job has «владелец, Telegram».

## The worker on the PC, separately

The translation comes from the branch `feat/translate` (protocol `tr-1`, beside C2; the contract `70e39a72eb7abb68` is the same). Either side can be first.

* **Only the server is updated.** Articles come in English 30 minutes after they were written, with the note «Перевода нет». The PC goes on sending its own
  «черновик готов», so there are two messages about one article. Drafts from before the switch do not come at all. Nothing breaks.
* **Only the worker is updated.** The server answers `UNSUPPORTED_PROTOCOL`, the worker writes that down once and goes on. No translation, no loss.
* **Both.** The PC translates at night after each article, then up to ten waiting drafts. It keeps its own «черновик готов» back when this server
  says that it will tell the owner itself: the switch is on and the listener was in contact within ten minutes. Errors and the morning message stay.

To update: not at night, when no job is running. Stop `serve` by its own command, check out the commit of `feat/translate` in the worker folder, start `serve`,
look at `c2worker night status`. Back: the same with `06090bb81e3cae6420dbfacbf44fcbda6f0c35ba`.

## Take it back

1. `wp --user=OWNER cyberdat-content telegram-switch off`. Nothing more is sent, presses do nothing. The site works as before. This alone is enough
   in most cases. Articles that were approved keep their time and go out: that is the publication, not Telegram.
2. `sudo systemctl disable --now cyberdat-content-telegram.service cyberdat-content-telegram-work.service`, remove the two units and
   `/usr/local/libexec/cyberdat-c2/telegram_approval.py`, `sudo systemctl daemon-reload`.
3. `python3 deploy/telegram-approval/package.py rollback --site SITE --backup NEW_DIR`. The files are what they were, byte for byte.

The three tables and the folder may stay: nothing else reads them. Approvals, refusals and publications made in Telegram are the same records as from
the site and stay. Old messages keep their buttons; without the service a press on them does nothing. Telegram holds presses for up to a day:
after a pause, presses of that day are carried out when the service comes back, if the article is still the same.

## For developers

`manifest.json` comes from git: `build.py`, and `build.py --check` in the tests. `tests/telegram-approval-package.test.py` installs and rolls back on a
copy, `tests/content-c2-telegram-approval.test.php` has the messages, presses and refusals on a real WordPress with a database,
`tests/content-c2-telegram-approval.test.py` the service against a Telegram of its own. The local stand with a pretend chat: `preview/telegram/README.md`.

# AI News, complete — one installation package

For Codex. Staging only, and **the installation needs the owner's word**. One package brings everything that was accepted on
29 December 2026: the look of AI News (theme 1.8.0, plugin `cyberdat-ai-news` 1.1.0), fresh topics and whole vendor bulletins for
Cybersecurity, and AI News itself: collecting, choosing, writing, the Content Queue, covers, publication. It replaces the packages
`fresh-and-bulletins` and `ai-news-look`.

It fits on every state the server may have: `cyberdat-content` 75a5d57 or 3ca7f66, the theme and `cyberdat-ai-news` 4d205b8 or cc67480,
also when `cyberdat-ai-news` is missing. Anything else is reported as `CHANGED` and nothing is written.

## What is new and what is not

* AI News has its own sources, its own timer, four tables of its own and its own limit: up to 2 stories a day, counted by the Berlin day.
  Without a real piece of news there is no story. The limit of 6 of Cybersecurity stays.
* The PC chooses and writes. AI News has its own small protocol `ai-1` on the same addresses (claim, complete, fail). **The contract of
  Cybersecurity stays `70e39a72eb7abb68`**, its jobs, approvals and covers keep every byte. Server and worker can be installed in any
  order: an older server refuses the question of a newer worker politely, an older worker never asks for AI News.
* A story waits in the Content Queue like any other. Nothing is published without the owner; the slots are shared and stay as they are set.
* The big story and the tiles of News and of the front page show the chosen background without words; the cover with words stays on the
  page of the story and in social cards. A post without a stored background shows what it showed before.
* `Bearer` counts as a key only when a value that looks like a key follows: 16 or more characters with a digit in it, or 32 and more.

HTTPS, robots.txt, the redirects, the check for prompt injection and the name of the client are as before.

## Install

Not in the windows 06:15–07:00, 12:15–13:00 and 18:15–19:00 Europe/Berlin and not while a C2 job is claimed.

```sh
git init -q ai-news-full && cd ai-news-full
git fetch -q --depth 1 https://github.com/CyberDat/CyberDat-AI.git <commit> && git -c core.autocrlf=false checkout -q FETCH_HEAD
git rev-parse HEAD                                                                    # prints the same commit
python3 deploy/ai-news-full/package.py check --site SITE                              # known / missing / installed, no CHANGED
python3 deploy/ai-news-full/package.py apply --site SITE --backup NEW_DIR             # NEW_DIR must not exist yet
python3 deploy/ai-news-full/package.py check --site SITE                              # 81 installed
```

Then, in this order:

1. `wp plugin activate cyberdat-ai-news` if it was missing or inactive. No `wp rewrite flush`. Reload PHP-FPM if OPcache does not check
   timestamps.
2. The network gate: `gate_patch.py check --file GATE.php`, `gate_patch.py write --file GATE.php --out GATE.new.php`, lint, compare, put it
   in place. The patch brings the vendor addresses of Cybersecurity and lets only `ai-collect` and `ai-check-sources` read the addresses
   of AI News.
3. The menu "Story sources": switch on `apache-struts`, `apache-tomcat`, `monai-label`, `movabletype`, `php-src`, `strapi`, `unrealircd`,
   `zammad`, `zammad-github`.
4. `wp --user=ADMIN cyberdat-content ai-install` makes the four tables. AI News is still off.
5. `wp --user=ADMIN cyberdat-content ai-check-sources` reads the list and one article of every source once, under the real name of the client, and
   stores nothing. A line `BAD` is a source that does not answer the server: report it, the others work without it.
6. `systemd/cyberdat-ai-news-collect.{service,timer}` to `/etc/systemd/system`, `systemctl daemon-reload`,
   `systemctl enable --now cyberdat-ai-news-collect.timer`.
7. `wp --user=ADMIN cyberdat-content ai-switch on`. `ai-status` shows what is there.

## Roll back

`ai-switch off` and `systemctl disable --now cyberdat-ai-news-collect.timer`; take the nine names off in "Story sources" (the older plugin
refuses a list with names it does not know); put the old gate back; then

```sh
python3 deploy/ai-news-full/package.py rollback --site SITE --backup THAT_DIR
```

The files are then what they were, byte for byte. The four tables and the jobs of AI News stay; the Content Queue of the older plugin
shows such a job and works (tested). If an approved AI story still holds a slot, take it off the schedule before the rollback: the older
plugin does not know how to publish it.

## For developers

`manifest.json` comes from git: `build.py`, and `build.py --check` in the tests. `tests/ai-news-full-package.test.py` installs and rolls back
on copies of every base, `tests/ai-news-gate.test.py` runs the patched gate, `tests/content-ainews.test.php` the parts of the server.

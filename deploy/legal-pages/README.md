# Legal pages, contact form, closed author data — one installation package

For Codex. Staging only, and **the installation needs the owner's word**. 18 files of the theme `cyberdat`, which becomes `Version: 1.12.0`; nine of them are new, none is
removed. Plugins, stored articles, covers, the contract, the worker on the PC and nginx stay as they are. It installs on 9d3acaf25a81d6339cf3196e8c718b8fcc8c43bb, that is
after `tools-check`. Anything else is reported as `CHANGED` and nothing is written.

## What it brings

* Six pages with the texts of the owner, kept in git as files of the theme: `/impressum/`, `/privacy-policy/`, `/disclaimer/`, `/editorial-policy/`, `/sources/`, `/contact/`.
  The database only holds title, address and status. The footer names them; "AI disclosure" is gone. Above the copyright stands "No cookies. No tracking. Just read."
* The Impressum is a missing page (404) without any link to it until the administrator has entered name, street, postcode and city under **Settings > Legal pages**.
  These fields live in the database only, never in git.
* A description of its own for each page but the Impressum, for search engines and preview cards. It is given to Rank Math by filters; nothing is written to the database.
* A contact form that sends plain text to info@cyberdat.eu and stores nothing of the letter.
* Approved articles say "Written with AI · Reviewed by a human editor", at display time; the stored text stays.
* No emoji script, no author pages, no list of users for visitors, "CyberDat Editorial" in feeds, the organization in the schema.

## Install: files first, pages second

```sh
git init -q legal-pages && cd legal-pages
git fetch -q --depth 1 https://github.com/CyberDat/CyberDat-AI.git <commit> && git -c core.autocrlf=false checkout -q FETCH_HEAD
git rev-parse HEAD                                                       # prints the same commit
python3 deploy/legal-pages/package.py check --site SITE                  # 9 new, 9 known, no CHANGED
python3 deploy/legal-pages/package.py apply --site SITE --backup NEW_DIR # NEW_DIR must not exist yet
python3 deploy/legal-pages/package.py check --site SITE                  # 18 installed
```

Reload PHP-FPM if OPcache does not check timestamps. Then the pages, as the user that owns the site, with the login of an administrator. The theme is tested on WordPress 7.1.5 and 7.1.4; the update of WordPress itself is a step of its own.
The command:

```sh
wp --path=SITE --user=ADMIN eval-file deploy/legal-pages/pages.php check               # what would change; writes nothing
wp --path=SITE --user=ADMIN eval-file deploy/legal-pages/pages.php apply OLD.json      # OLD.json must not exist yet; keep it for the way back
wp --path=SITE --user=ADMIN eval-file deploy/legal-pages/pages.php check               # nothing left to do
```

* The draft "Privacy Policy" of WordPress becomes the page; no second one is made. A second `apply` changes nothing.
* A **published** page with a text of its own at one of the six addresses stops the command. Tell the owner, do not delete it.
* Older open pages such as `/privacy/` or `/ai-disclosure/` are only named in the output. What happens to them is the owner's decision.
* The command does not ask for the address of the owner and never prints it. The owner types it into the form; do not put it into a command, a ticket or a log.

Between the two steps the new footer already links five pages that do not exist yet, so run them one after the other.

## Mail

Staging stays as it is: its filter stops every mail, and the form then says "Your message was not sent. Please write to info@cyberdat.eu." That is the correct answer there.
Without the four constants the form uses `wp_mail()` as it is. For a real mail server put all four into `wp-config.php`, never into git:

```php
define( 'CYBERDAT_SMTP_HOST', '…' );
define( 'CYBERDAT_SMTP_PORT', 587 );   // 587: STARTTLS, 465: TLS from the first byte
define( 'CYBERDAT_SMTP_USER', '…' );
define( 'CYBERDAT_SMTP_PASS', '…' );
```

The connection is encrypted and the certificate checked, or nothing is sent. Only some of the four means: nothing is sent. They are used for the letters of this form only.

The form counts letters per address for ten minutes. It keeps a keyed hash, never the address; WP-Cron deletes the hashes, so the system timer of WP-Cron must keep running.
The web server must hand over the real address of the visitor as `REMOTE_ADDR`; otherwise all visitors share one limit of three letters in ten minutes.

## Check

* `grep '^Version:' SITE/wp-content/themes/cyberdat/style.css` prints `Version: 1.12.0`;
* as a visitor `/privacy-policy/`, `/disclaimer/`, `/editorial-policy/`, `/sources/`, `/contact/` answer 200 and `/impressum/` 404; the footer has no link to the Impressum;
* after the owner has filled in the form: `/impressum/` answers 200 with `X-Robots-Tag: noindex, noarchive` (beside the noindex staging sends for everything), the footer links it
  first, `/page-sitemap.xml` does not list it, `/robots.txt` does not name it;
* `/privacy-policy/`, `/disclaimer/`, `/editorial-policy/`, `/sources/`, `/contact/` have one `<h1>`, `description`, `og:title` and `og:description` each and stand in `/page-sitemap.xml`.
  A canonical is there once the site may be indexed: Rank Math leaves it out on a page with noindex, so staging shows none;
* `/?author=1`, `/author/LOGIN/`, `/wp-json/wp/v2/users` and `/wp-json/wp/v2/users/1` answer 404 without a redirect; a logged-in editor still sees the users in the editor;
* `/contact/` sends `Cache-Control: no-store`. A page cache in front of PHP must leave `/contact/` and `/impressum/` alone;
* an approved article shows "CyberDat Editorial · Written with AI · Reviewed by a human editor".

If Rank Math shows an old sitemap, save its sitemap settings once; `pages.php` already empties its cache.

## Take it back: pages first, files second

```sh
wp --path=SITE --user=ADMIN eval-file deploy/legal-pages/pages.php rollback OLD.json
python3 deploy/legal-pages/package.py rollback --site SITE --backup NEW_DIR
```

Then reload PHP-FPM. Every file and every page is what it was; a page somebody edited since stops the first command. The address in Settings stays in the database until it is removed
with `wp --path=SITE option delete cyberdat_legal`.

## For developers

`manifest.json` comes from git: `build.py`, and `build.py --check` in the tests. `tests/legal-pages-package.test.py` installs and rolls back on a copy; `tests/legal-pages.test.py`
runs a real WordPress with made-up people and a mail server of its own. The date behind "Last changed" is `CYBERDAT_LEGAL_CHANGED` in `inc/legal.php`: change it with the texts.

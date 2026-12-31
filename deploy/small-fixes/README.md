# Small fixes of the site — one installation package

For Codex. Staging only, and **the installation needs the owner's word**. The package changes the plugin `cyberdat-content` and the theme `cyberdat`
(1.10.1). It installs on bbcdd6cf19e2681abfd105751e8bb0f3dd4ec13a, the state after the package `telegram-approval`. Anything else is reported as `CHANGED`
and nothing is written. No table, no service, no change of the C2 contract, the worker stays as it is.

## What is new

1. **The browser can translate an article.** The page of a published article is open for a translator. `translate="no"` stays on CVE and CWE numbers,
   versions, commands and names of products and companies. Articles that are already out get it, too: the theme does it when the page is shown. In the
   Content Queue the whole article stays closed as before, and the texts for Telegram and their hash are the same, so stored translations stay valid.
2. **The grey line** under the headline: «CyberDat Editorial · Reviewed by a human editor · AI illustration · 31 Dec 2026». The caption below the cover is
   gone. «AI illustration» stands there only when the article has such a picture.
3. **A command for old drafts** without a background (step B).
4. **Times in News** are on the reader's clock. Without JavaScript they say UTC: «Today 16:20 UTC».
5. **Analysis, Guides and Learning are hidden** until a section has three published stories, and come back by themselves. Hidden means: no entry in the
   main menu and the footer menu, no block on the home page, no link on tool pages and in Threat Intelligence, `noindex` and not in the sitemap. The address
   itself still answers. Menus in the database are not changed. Sample stories do not count (step A1).

## A. Install the files

**A1. Look first** (read only): how the sample stories are marked. A story does not count when it has the meta `_cyberdat_staging_fixture`, or when its
title, excerpt or text says `SAMPLE DATA` in capitals.

```sh
wp() { sudo -u cyberdat-staging /usr/bin/php /usr/local/libexec/cyberdat-c2/wp-cli.phar --path=/var/www/cyberdat-staging/public "$@"; }
for s in analysis guides learning; do echo "$s"; wp post list --post_type=post --post_status=publish --editorial_format=$s --fields=ID,post_title,_cyberdat_staging_fixture; done
```

If a sample story has neither sign, stop and tell the owner: it would count as a real one.

**A2. Install.** Not while a C2 job is claimed: the PC writes from 00:00 to 10:00 Europe/Berlin.

```sh
git init -q small-fixes && cd small-fixes
git fetch -q --depth 1 https://github.com/CyberDat/CyberDat-AI.git <commit> && git -c core.autocrlf=false checkout -q FETCH_HEAD
git rev-parse HEAD                                                       # prints the same commit
python3 deploy/small-fixes/package.py check --site SITE                  # 22 known and 4 missing, no CHANGED
python3 deploy/small-fixes/package.py apply --site SITE --backup NEW_DIR # NEW_DIR must not exist yet
python3 deploy/small-fixes/package.py check --site SITE                  # 26 installed
```

Reload PHP-FPM if OPcache does not check timestamps. Restart `cyberdat-content-telegram-work.service`: it is a long WP-CLI process and still has the old
files in memory. Empty the page cache and the sitemap cache of Rank Math, if they are on.

**A3. Check.** On the public site, as a visitor:

* an article of Cybersecurity and one of AI News: the grey line has the new words, no caption below the cover; the browser offers a translation, and
  the names stay as they are;
* `/news/`: the time below the line of the pulse is the local time of the browser;
* the home page, the main menu and the footer: no Analysis, Guides and Learning as long as they hold only sample stories;
  `curl -s SITE_URL/analysis/ | grep -i robots` says `noindex`.
* `wp cyberdat-content telegram-status` as before the installation.

## B. Backgrounds for old drafts

New drafts take their first picture as the background by themselves. This does the same for older ones, through the same function (`cdca_images_first`).

```sh
wp --user=OWNER cyberdat-content first-backgrounds           # only the list, changes nothing
wp --user=OWNER cyberdat-content first-backgrounds --apply   # sets them
```

Show the owner the list before the second command. Only drafts in `draft_ready` and `in_review` are touched. Jobs #14–#19, test jobs, approved and rejected
articles and every draft with a chosen background stay as they are. «No finished picture for the newest text» means that the pictures were drawn for
another text or never finished. Nothing is approved. With Telegram on, the messages of these drafts get their cover. A single choice can be changed in the
Content Queue as always.

## Take it back

`python3 deploy/small-fixes/package.py rollback --site SITE --backup NEW_DIR`, then reload PHP-FPM and restart the service as above. The files are what they
were, byte for byte. Backgrounds set in step B stay, they are ordinary choices.

## For developers

`manifest.json` comes from git: `build.py`, and `build.py --check` in the tests. `tests/small-fixes-package.test.py` installs and rolls back on a copy.
`tests/content-c2-telegram-texts.test.php` holds the texts for the translation against those of bbcdd6c. `tests/theme-translate.test.php`,
`tests/theme-sections.test.php` and `tests/local-time.test.cjs` have the theme, `tests/content-c2-one-button.test.php` the command. The stand:

```sh
QUEUE_PORT=8109 QUEUE_NAME=cyberdat-small-fixes QUEUE_SEED=seed-small-fixes.php sh preview/queue/up.sh NEW_DIR/wp-content/plugins COMMIT
```

A name is kept by `<code class="cd-name" translate="no">`. Chrome takes any other closed element inside a sentence for the end of the sentence, and the
translation of both halves gets worse (seen in Chrome 159 on 31 December 2026).

# AI News: installation package

For whoever installs it on staging (Codex, after the owner's approval). Prepared and tested locally only; nothing here was
installed anywhere. Two independent parts:

| Part | Package | What it brings |
|---|---|---|
| Plugin `cyberdat-ai-news` 1.0.0 | this directory | post type `ai_news`, topics, fields, edit form, checks |
| Theme 1.5 | `../theme-redesign/` (its README) | the pages, the menu item, `assets/css/ai-news.css` |

The theme works without the plugin (no menu item, no pages). The plugin works with an older theme: its stories then appear
as plain text.

## Install

Look first: no page may have the slug `ai-news`, because the section takes that address.

```sh
wp post list --post_type=page --name=ai-news          # must be empty
python3 plugin_package.py check    --plugins /path/to/wp-content/plugins
python3 plugin_package.py apply    --plugins /path/to/wp-content/plugins --backup /path/to/new-backup-dir
wp plugin activate cyberdat-ai-news                   # adds the 14 topics and the addresses
```

Then the theme package. The menu item appears with the first published story. Reload PHP-FPM if OPcache does not check
timestamps.

## Roll back

```sh
wp plugin deactivate cyberdat-ai-news
python3 plugin_package.py rollback --plugins /path/to/wp-content/plugins --backup /path/to/new-backup-dir
```

Stories, topics and covers stay in the database and are back after the next activation.

## What it does and does not do

* It fetches nothing, generates nothing and has no REST route or cron job. A story becomes public (now or at a set time) only
  when a logged-in person who may publish saves it and nothing is missing: headline, dek, type, three short lines, a key
  fact, an https source and, for an article, the three common sections. Otherwise it stays a draft and the form says why.
* "AI-assisted · reviewed by an editor" appears after an editor ticked "I have checked this text against its sources". The
  review belongs to exactly that text; any change of headline, dek or fields ends it.
* The wire holds stories with the format `card`. "Live" and "Live wire" appear only while the newest one is under 24 hours old.
* The top five are places an editor gives (1 to 5). The newest story with a place wins; with fewer than five the block is
  called "Top stories". The lead is the newest story marked as lead, else the newest article with a cover.
* The newsletter form stays away until the filter `cyberdat_ai_news_newsletter_url` returns an https address.
* The worker does not write AI News yet. When the contract has a profile for it, `cdan_save_document()` takes that document
  and `wp_insert_post()` with the status `draft` makes the story an editor then checks.

## Tests

`tests/ai-news.test.cjs` runs without WordPress. On the local stand (`preview/local`): `wp eval-file ai-news-test.php` (30
checks inside WordPress) and `tests/ai-news-browser.test.cjs` with `STATE=real` and `STATE=full`.

# The look of AI News — theme 1.8.0, plugin cyberdat-ai-news 1.1.0

Staging only; owner approval required. Base exactly `4d205b8c3ebbbb8ebff516ffa43828c3457ad1c9` (theme 1.7.4, plugin 1.0.0). 28 paths in
manifest.json: 20 written, 8 removed (the pages, blocks and share script of the former section `/ai-news/`). `header.php`, `footer.php`,
`logo.php`, `functions.php` and the logo styles in `design.css` stay as they are. No other plugin, table, menu, setting or cache changes.

## What changes

* An AI News story has the page of the approved mockup (`single-ai_news.php`, `assets/css/ai-news.css`). A block without data is left out.
* The list of AI News is the tab `/news/ai/`, a topic of News like Cybersecurity; its stories stand at `/news/ai/<name>/`.
* `/ai-news/` and everything below it answers 301 to the new address. While no AI story is published there is no tab and `/news/ai/`
  answers 302 to `/news/` (before, WordPress guessed a page whose name begins with "ai" and led to a tool).
* Headings are `#f7f9fc` on the whole site, also "Tools" and the names of the topics on News. The name of the product is `#ffd24a` in the big story of News, in the lead story of the
  front page and in the headline of an article. It is the stored fact `Product` or `Model`; without a match the headline stays white.
* New optional field of a story: a technical term with one or two sentences. AI topics have no public page any more.

## Install and roll back

```
python3 look_package.py check --site /var/www/cyberdat-staging/public
# expected: 28 original; four not touched: same. Drift: STOP.  (24 original, 4 missing: the plugin is not on the server, it is added)
python3 look_package.py apply --site /var/www/cyberdat-staging/public --backup /new/backup/package
python3 look_package.py check --site /var/www/cyberdat-staging/public
# expected: 28 installed; four not touched: same
python3 look_package.py rollback --site /var/www/cyberdat-staging/public --backup /same/backup/package
```

Run it in `deploy/ai-news-look` of an exact clean checkout, not in the windows 06:15–07:00, 12:15–13:00 and 18:15–19:00 Europe/Berlin.
It is independent of the plugin cyberdat-content: that plugin may be installed before or after it. The theme file `article-v3.css` is
part of this package; if another package changed it on the server, `check` says CHANGED and nothing is written.

Back up the theme and the plugin directory first, verify the copy by SHA-256, and write down whether the plugin cyberdat-ai-news is
active. A plugin that was missing or inactive needs `wp plugin activate cyberdat-ai-news`; an active one needs nothing. No
`wp rewrite flush`: the theme adds the addresses while WordPress reads its rules. Clear the OPcache of the changed files or reload the
staging pool. HTTP 500 or a new fatal error: roll back at once.

## Look afterwards

| Address | Expected without AI stories |
|---|---|
| `/news/ai/` | 302 to `/news/` |
| `/ai-news/`, `/ai-news/topic/models/` | 301 to `/news/ai/` |
| `/news/` | no tab and no door AI; white headlines, the product in the big one yellow |
| a published Cybersecurity article | white headline, the product yellow when it is named there |
| `/`, `/tools/`, `/threat-intelligence/` | as before, headings white |

## Tests

`tests/ai-news-look.test.cjs` (files, contrast, installation and rollback on a copy), `tests/headline.test.php`,
`tests/news-address.test.php`, `tests/ai-news.test.cjs`; on the local stand `tests/ai-news-browser.test.cjs` with STATE=real, full and empty.

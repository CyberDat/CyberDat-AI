# News, live feed, figures that open their list

For Codex. Theme 1.7.0 and plugin `cyberdat-threat-analytics` 2.2.0 from one commit, on top of what stands on staging:

* theme 1.6.0 (`6011d9d`) with the threat map, its flags and the OWASP 2026 tools (`1c4b6ca`);
* plugin 2.1.1 with its `live.php` (`165c7e4`, branch `snapshot/staging-analytics-20261227`).

**The installation needs the owner's word.** Staging only. Prepared and tested locally. Files only: no database, option, menu,
article or cron change, and no `wp rewrite flush`: the theme adds the addresses of News while WordPress reads its rules.
`cyberdat-content` and `cyberdat-research` are not touched.

What changes:

* `/news/` (posts of the format News and AI News together), `/news/cybersecurity/` with `?show=exploited|vulnerabilities|investigations`,
  `/news/crypto-security/` from its first published story on (category `crypto-security` or `crypto`). A new topic is one entry
  of `cyberdat_news_topics()` in `inc/news.php`.
* The live list of official records on News and on the home page: `GET /wp-json/cyberdat/v1/signals`, with the same permission as
  `/cyberdat/v1/exposure`.
* The figures of Threat Pulse and Threat Intelligence and the days of "Last 14 days" open the records window. New in the plugin:
  `group=all` (`kev`, `nvd`, `advisories`) of `/records`. `/live` is answered by the `live.php` of staging, as before.
* AI News leaves the main menu; its pages mark News. If the menu in the database holds its own item for `/ai-news/`, that item stays
  visible: tell the owner, this package does not change menus.
* The version table of an article on phones.

`manifest.json` lists every file with its SHA-256 before and after. `header.php`, `footer.php`, `template-parts/components/logo.php`,
`assets/css/design.css` (with the logo's styles) and the plugin's `live.php` stay byte for byte; `check` shows them as `same`. The
files of the map, the flags and the tools are not in the package, `functions.php` is not either.

## Get it: straight from GitHub, no archive

```sh
git init -q news-src && cd news-src
git fetch -q --depth 1 https://github.com/CyberDat/CyberDat-AI.git <commit, 40 characters>
git -c core.autocrlf=false checkout -q FETCH_HEAD
git rev-parse HEAD                      # the same 40 characters: git has checked every file
```

## Install

`--site` is the WordPress directory, the one with `wp-content` in it.

```sh
cd deploy/news-live
python3 news_package.py check --site /path/to/wordpress                                   # original and missing only
python3 news_package.py apply --site /path/to/wordpress --backup /path/to/new-backup-dir
```

`check` changes nothing. `CHANGED <file>` means that the file on staging is not the one of the state above: `apply` refuses and
writes nothing. Send that file back, do not force it.
Reload PHP-FPM if OPcache does not check timestamps, purge a page cache if there is one.

Then look at 390 px and 1440 px:

* `/news/`, `/news/cybersecurity/`, `/news/page/2/`, `/ai-news/`; `/news/crypto-security/` is 404 while it has no story;
* home: the feed moves, Pause stops it, a figure of Threat Pulse and a day open the window, the count is that of the figure;
* `/threat-intelligence/`: the map with its flags works, the six cards open the window with the number on the card;
* an article with several fixed versions on a phone; the logo and the footer are the old ones.

`/wp-json/cyberdat/v1/signals` and `/wp-json/cyberdat-analytics/v1/live?view=pulse` answer 200 only with the staging login.

## Roll back

```sh
python3 news_package.py rollback --site /path/to/wordpress --backup /path/to/new-backup-dir
```

It puts back exactly the replaced files and removes the added ones. A transient `cyberdat_news_index_1` ends by itself after ten minutes.

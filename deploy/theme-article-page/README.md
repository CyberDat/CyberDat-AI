# Article page and headings: theme package

For Codex. Theme 1.6.0, on top of the installed theme `4a5d8c0` (1.5.0). **The installation needs the owner's word.** Prepared and
tested locally only. Theme files only: no plugin, database, option, menu or URL changes. Install it **before** the package of the
plugin and the worker (`c2-writer-style-20261226.14`): the new article page uses its styles and fonts. Until then the old
article page works with the new styles.

What changes:

* Article page after the owner's mockup: Space Grotesk and JetBrains Mono from `assets/fonts/`, no request to another server.
* Headings `#a9e6ea`, weight 600, letters at their natural distance; links are cyan and underlined, titles in lists white.
* Menu: on the front page only Home is marked, also when the menu holds links like `?page_id=12`. The fallback menu has no Topics.
* Threat signals: the product, then what the flaw allows in the words of CISA or NVD; entries of CISA KEV first; a CVE whose text
  names no product is not shown. The latest signal of Threat Pulse follows the same rule.

`manifest.json`: 20 files, each with the SHA-256 of the installed and of the new version. Two of them came with the content
plugin's theme module and are part of this package now: `assets/css/article-v3.css`, `single-c2-article.php`; `inc/article-v3.php`
stays as it is.

## Get it: straight from GitHub, no archive needed

```sh
git init -q theme-src && cd theme-src
git fetch -q --depth 1 https://github.com/CyberDat/CyberDat-AI.git <theme commit, 40 characters>
git -c core.autocrlf=false checkout -q FETCH_HEAD
git rev-parse HEAD                      # the same 40 characters: git has checked every file
```

## Install

```sh
cd deploy/theme-article-page
python3 theme_package.py check --theme /path/to/wp-content/themes/cyberdat      # original and missing only
python3 theme_package.py apply --theme /path/to/wp-content/themes/cyberdat --backup /path/to/new-backup-dir
```

`check` changes nothing. `CHANGED <file>` means that somebody edited the file after 1.5.0: `apply` refuses, merge that edit first.
Reload PHP-FPM if OPcache does not check timestamps, purge a page cache if there is one.

Then look at 390 px and 1280 px: home (only Home is marked, signals with product names), `/tools/`, `/news/`, `/ai-news/`,
`/threat-intelligence/`, an ordinary post, a C2 article.

## Roll back

```sh
python3 theme_package.py rollback --theme /path/to/wp-content/themes/cyberdat --backup /path/to/new-backup-dir
```

If the plugin of `.11` stays installed, its article page is readable with the old styles, but without the red box and the fonts.

# Theme redesign 1.3 — installation package

For whoever installs it on staging (Codex, after the owner's approval). Prepared and tested locally only; nothing here
was installed anywhere. Theme files only: no plugin, database, option, menu, URL or tool changes.

| | |
|---|---|
| Branch | `feat/theme-redesign` |
| Base | `snapshot/staging-theme-20261124` @ `e781091` (a month old) |
| Files | `manifest.json`: 12 modified, 41 added, 0 removed, each with the SHA-256 of the original and of the new version |

## Before the installation: compare with the live theme

The base is a month old, so the live theme may contain later edits. `check` compares the live files and changes nothing:

```sh
python3 theme_package.py check --theme /path/to/wp-content/themes/cyberdat
```

* `N missing, M original`: as expected, the package can go on.
* `append functions.php`: functions.php has later content (the Threat Map of 2026-11-25 added a line, for example). It is
  kept; the installation only adds `require_once __DIR__ . '/inc/redesign.php';` at the end.
* `CHANGED <file>`: somebody edited this file after the snapshot. `apply` refuses. Merge that edit into the branch, run
  `node build-manifest.cjs` with the live version as the new base, and start again. Never overwrite it.

Files edited later in other branches and **not** touched here: `inc/assets.php`, everything of the Threat Map, the tools
(`assets/js/<tool>/`, `inc/tool-*.php`, `template-parts/tools/`), `inc/article-v3.php`, `single-c2-article.php`.

`template-parts/home/threat-pulse.php` is changed in version 1.1 (figures first, explanations under Details). The analytics
plugin renders the same file for its live refresh, so both stay equal; every `data-` attribute its script uses is kept.

## Install

```sh
python3 theme_package.py apply --theme /path/to/wp-content/themes/cyberdat --backup /path/to/new-backup-dir
```

It checks again, copies every file it will replace to the backup, writes each file atomically with the mode and owner of
the one it replaces (functions.php last) and verifies all hashes. Reload PHP-FPM if OPcache does not check timestamps, and
purge a page cache if there is one.

Then look at: home, `/tools/`, one tool with its sample input, a normal article, a C2 article, `/threat-intelligence/`,
`/news/`, search and a missing page, at 390 px and 1280 px.

## Roll back

```sh
python3 theme_package.py rollback --theme /path/to/wp-content/themes/cyberdat --backup /path/to/new-backup-dir
```

functions.php goes first, so nothing loads the new files while they are removed. The theme is then byte-identical to the
state before the installation. A file edited after the installation stops the rollback; restore the others by hand from
`<backup>/files/` and delete the paths under `added` in `<backup>/record.json`.

## What needs staging to be confirmed

* The Research plugin on staging has functions this repository does not. The local stand replaces them, so the live
  refresh of Threat Pulse and the real projection were not exercised with the new page.
* `GET /wp-json/cyberdat/v1/exposure` answers only where the home preview is allowed (`REMOTE_USER` from Basic Auth).
* C2 articles keep their own layout; only its palette variables follow the theme.
* The footer links to Impressum, Privacy, Editorial policy and AI disclosure only when a published page has the slug
  `impressum`, `privacy` / `privacy-policy` / `datenschutz` (or is the privacy page of the settings), `editorial-policy`,
  `ai-disclosure`. No texts come with this package.
* Inter (variable, latin, 27 KB) is served from `assets/fonts/`; its README has the origin and the OFL licence.

## Tool cards

`inc/tool-previews.json` holds the question, the invented input and the engine's output for every tool. Change a text only
together with `tests/tool-previews.test.cjs`, which runs the engines. A new tool needs an entry here and a case there; the
windows keep one height at every width; the browser test fails when a text does not fit.

`template-parts/tool-art/<slug>.svg` is the drawing beside the window, inlined by the card. The markup is the finished
picture; `class="art-..."` with `--t` (start) and `--d` (length) plays it, see the end of `assets/css/tool-card.css`. A
drawing animates opacity and transform only, and its ids start with `art-<slug>-`.

## Components

`inc/components.php` and `template-parts/components/`: badge, cover, card, list, section head, empty state, sidebar, logo,
tool card. A new section needs a query and these calls, no new CSS:

```php
$stories = cyberdat_stories( 5, array(), array( 'category_name' => 'ai-news' ) );
cyberdat_section_head( 'AI News', 'ai-news-heading', home_url( '/ai-news/' ), 'All AI News' );
foreach ( $stories as $i => $story ) { cyberdat_component( 'card', array( 'story' => $story, 'feature' => 0 === $i ) ); }
```

One accent for all categories. Coral means one thing: the CVE a story names, or the signal, is in the CISA KEV catalogue.

## Tests

`tests/exposure-search.test.cjs`, `tests/tool-previews.test.cjs` (all 11 card previews equal the engines' output) and
`node build-manifest.cjs --check` run without a browser; `tests/theme-design-browser.test.cjs` runs against
`preview/local`.

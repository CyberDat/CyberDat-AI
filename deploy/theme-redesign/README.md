# Theme redesign 1.5 — installation package

For whoever installs it on staging (Codex, after the owner's approval). Prepared and tested locally only; nothing here
was installed anywhere. Theme files only: no plugin, database, option, menu, URL or tool changes.

| | |
|---|---|
| Branch | `feat/theme-redesign` |
| Base | `snapshot/staging-theme-20261124` @ `e781091` (a month old) |
| Files | `manifest.json`: 13 modified, 57 added, 0 removed, each with the SHA-256 of the original and of the new version |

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
(`assets/js/<tool>/`, `inc/tool-*.php`, `template-parts/tools/`).

### The approved C2 article is not overwritten

`single-c2-article.php`, `inc/article-v3.php` and `assets/css/article-v3.css` belong to the content plugin, which loads them
itself. They are in this branch byte for byte as in `feat/content-agent-c2-identity-flow` @ `d699415`, the only later branch
that changed theme files, and it changed only these three. The package never writes them. `check` prints one line for each:

* `same`: the approved version.
* `DIFFERS`: staging has a newer one. It is kept. Look at a C2 article and an ordinary post after the installation.
* `MISSING`: the package stops, because ordinary posts use the same stylesheet.

The module gives `document/3` to `/5` their stylesheet and body class, but not a group story (`document/6`), which then
appears without styles. `inc/redesign.php` adds both for it; the module itself is unchanged.

`template-parts/home/threat-pulse.php` is changed in version 1.1 (figures first, explanations under Details). The analytics
plugin renders the same file for its live refresh, so both stay equal; every `data-` attribute its script uses is kept.

## Install

```sh
python3 theme_package.py apply --theme /path/to/wp-content/themes/cyberdat --backup /path/to/new-backup-dir
```

It checks again, copies every file it will replace to the backup, writes each file atomically with the mode and owner of
the one it replaces (functions.php last) and verifies all hashes. Reload PHP-FPM if OPcache does not check timestamps, and
purge a page cache if there is one.

Then look at: home, `/tools/`, one tool with its sample input, a normal article, a C2 article (a single one and a group),
`/threat-intelligence/`, `/news/` and its second page, `/topics/`, one topic, search and a missing page, at 390 px and 1280 px.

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
* The Topics page keeps its own text on top. When that text already links to topics, the page adds no list of its own.
  `/topics/` shows the 14 newest stories without a second page (that address belongs to the topics); every topic has all of
  its stories with pagination.
* The footer links to Impressum, Privacy, Editorial policy and AI disclosure only when a published page has the slug
  `impressum`, `privacy` / `privacy-policy` / `datenschutz` (or is the privacy page of the settings), `editorial-policy`,
  `ai-disclosure`. No texts come with this package.
* Inter (variable, latin, 27 KB) is served from `assets/fonts/`; its README has the origin and the OFL licence.

## AI News

The pages of AI News are in this package (`archive-ai_news.php`, `taxonomy-ai_topic.php`, `single-ai_news.php`, `inc/ai-news.php`,
`template-parts/ai-news/`). Their content comes from the plugin `cyberdat-ai-news`, see `../ai-news/README.md`. Without the
plugin they are not used and the menu has no AI News item.

## Tool cards

`inc/tool-previews.json` holds the question, the invented input and the engine's output for every tool. Change a text only
together with `tests/tool-previews.test.cjs`, which runs the engines. A new tool needs an entry here and a case there; the
windows keep one height at every width; the browser test fails when a text does not fit.

`template-parts/tool-art/<slug>.svg` is the drawing beside the window, inlined by the card. The markup is the finished
picture; `class="art-..."` with `--t` (start) and `--d` (length) plays it, see the end of `assets/css/tool-card.css`. A
drawing animates opacity and transform only, and its ids start with `art-<slug>-`.

## Components

`inc/components.php` and `template-parts/components/`: badge, cover, card, list, bento (one to five stories, the first
large), feed, section head, empty state, logo, tool card. A new section needs a query and these calls, no new CSS:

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

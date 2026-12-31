# Heads of the sections with moving pictures — one installation package

For Codex. Staging only, and **the installation needs the owner's word**. The package changes the theme `cyberdat` (1.11.0) and nothing else. It installs on
b0f832599aa06d165fb19ad662454d763bb3bac7, the state after the package `news-logos`. Anything else is reported as `CHANGED` and nothing is written.
No plugin, no table, no option, no service, no setting of the web server; the worker stays as it is.

## What is new

1. **One head for Home, News, Cybersecurity, AI, Tools and Threat Intelligence**: a band as wide as the page with the heading, a sentence, real numbers and a
   moving picture. Up to 860 px the picture stands above the text. Later pages of a list ("Older stories") are as they were.
2. **The pictures show data of the site**: the newest published stories on the wall of News, the CVE of the newest story with the label Actively exploited, the
   first four countries of the DDoS layer of the threat map with their shares, the available tools. Nothing to show means nothing shown, no made-up value.
3. **The tiles "Choose your topic" on News** have pictures too: Vulnerabilities, Investigations, AI. A tile needs a published story, one tile alone is no block.
4. Exactly one `h1` per page, the title and the markup for search engines are the same as before. On Home the lead story is an `h2` now and looks the same.

The browser draws on a canvas with scripts of this site, no request to another one. It draws only while the picture is seen, a button stops it, and with
reduced motion or Save-Data it is one still picture. Without JavaScript the text and the background remain.

## Install

```sh
git init -q section-headers && cd section-headers
git fetch -q --depth 1 https://github.com/CyberDat/CyberDat-AI.git <commit> && git -c core.autocrlf=false checkout -q FETCH_HEAD
git rev-parse HEAD                                                          # prints the same commit
python3 deploy/section-headers/package.py check --site SITE                  # 14 known and 12 missing, no CHANGED
python3 deploy/section-headers/package.py apply --site SITE --backup NEW_DIR # NEW_DIR must not exist yet
python3 deploy/section-headers/package.py check --site SITE                  # 26 installed
```

Reload PHP-FPM if OPcache does not check timestamps. **Empty the page cache, if one is on** (`wp cache flush` and the cache of the plugin or of nginx): an old
page asks for the new styles without having the new head. If the site itself sends a
Content-Security-Policy, `img-src` has to allow `data:` on `/tools/` (the drawings on the turntable); the scripts are files of the theme.

`template-parts/components/tools-hero.php` stays on the server, without a caller. The package deletes nothing.

## Check

As a visitor, on a computer and on a phone:

* `/`, `/news/`, `/news/cybersecurity/`, `/news/ai/`, `/tools/`, `/threat-intelligence/`: the head with its picture, one `h1`, no sideways scrolling, no
  error in the console;
* `/news/`: the headlines on the wall are those of the newest articles; the number of stories fits the list; Pause stops the stories and the picture;
* `/news/cybersecurity/`: "CVE-… exploited" is the CVE of the newest article with the red label, or "Vulnerability exploited" when there is none;
* `/threat-intelligence/`: countries and per cent are the first of the layer DDoS targets for 7 days on the map below. If that layer is not up to date, the globe has
  no country and the line "DDoS targets, 7 days" is not there. The map, the periods and the top 10 are as before;
* `/tools/`: twelve tools on the turntable, the filters and counters as before;
* `/news/page/2/`: no head, the heading where it was.

## Take it back

`python3 deploy/section-headers/package.py rollback --site SITE --backup NEW_DIR`, then reload PHP-FPM and empty the page cache as above. The files are what they
were, byte for byte, and the new ones are gone.

## For developers

`manifest.json` comes from git: `build.py`, and `build.py --check` in the tests. `tests/section-headers-package.test.py` installs and rolls back on a copy,
`tests/section-hero.test.php` has the data and the tiles, `tests/section-scenes-browser.test.cjs` draws every scene without WordPress, and
`tests/section-hero-browser.test.cjs` goes through all states on the stand:

```sh
C2_VENDOR=/path/to/composer/vendor QUEUE_PORT=8111 QUEUE_NAME=cyberdat-section-headers QUEUE_SEED=seed-section-headers.php sh preview/queue/up.sh NEW_DIR b0f8325
CHANGE=1 STORIES=3 RADAR=old php /repo/preview/queue/seed-section-headers.php   # in its web container: what is out, everything else as at the start
```

The points of the countries: `tools/threat-map/build-country-points.cjs` with world-atlas 2.0.2 (see `assets/maps/NOTICE.md`).

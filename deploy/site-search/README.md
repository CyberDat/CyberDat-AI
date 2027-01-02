# Search by CVE and product on the whole site — one installation package

For Codex. Staging only, and **the installation needs the owner's word**. 14 files of the theme `cyberdat`, which becomes `Version: 1.14.0`; 2 of them are new, none is removed.
Plugins, articles, settings, the worker on the PC and nginx stay as they are. It installs on 71ab32197120f01fa5d6a934c0416408bf55069a, that is after `guides`.
Anything else is reported as `CHANGED` and nothing is written. The package `topic-identity` changes the plugin only: it may be installed before or after this one.

## What it brings

* One index for the search "Am I affected?": CISA KEV, all active NVD records of `cdra_items` (number, up to 160 characters of the description, CVSS score, date), advisories, our
  stories and guides. It is made once after each Research sync and kept, compressed, in the option `cyberdat_exposure_index` (not autoloaded).
* One block in three places: the home page, `/threat-intelligence/` right below the head, and the page of search results (`/?s=`), which now has "Articles" and "Vulnerabilities".
* The condition is that of the home page today, `cyberdat_home_preview_allowed()`. Where it says no, there is no block and no route, and the results page has the articles only.
* In the feed of Threat Intelligence: the name of the source instead of its identifier, and descriptions that end with a whole word.

## nginx: nothing to change

The template of our site has no `gzip_types`, and by default nginx compresses `text/html` only, not `application/json`. So the route sends the kept gzip bytes itself, with
`Content-Encoding: gzip` and `Vary: Accept-Encoding`; nginx passes them on and never compresses twice. PHP needs zlib: `php -m | grep zlib`, in the PHP of the web server.
The configuration of the server itself was not looked at from here. The check below shows what really arrives.

## Install

```sh
git init -q site-search && cd site-search
git fetch -q --depth 1 https://github.com/CyberDat/CyberDat-AI.git <commit> && git -c core.autocrlf=false checkout -q FETCH_HEAD
git rev-parse HEAD                                                      # prints the same commit
python3 deploy/site-search/package.py check --site SITE                 # 2 new, 12 known, no CHANGED
python3 deploy/site-search/package.py apply --site SITE --backup NEW_DIR # NEW_DIR must not exist yet
python3 deploy/site-search/package.py check --site SITE                 # 14 installed
```

Reload PHP-FPM if OPcache does not check timestamps.

## Check

* `grep '^Version:' SITE/wp-content/themes/cyberdat/style.css` prints `Version: 1.14.0`;
* the index, with the login staging asks for:
  `curl -s -D - -o index.gz -H 'Accept-Encoding: gzip' https://STAGING/wp-json/cyberdat/v1/exposure` gives 200, `content-encoding: gzip`, an `etag`, and a file of about 500 KB
  (about 40 KB means that the NVD records are missing); `gzip -t index.gz` is silent;
* the same address once more with `-H 'If-None-Match: <the etag>'` gives 304 and no body;
* `/?s=CVE-2026-163819` has one line under "Articles" and the CVE under "Vulnerabilities"; the same search works on `/` and on `/threat-intelligence/`;
* `/?s=CVE-2019-9999` names CVE Program and NVD; no text says that somebody is safe;
* in the network log of the browser, a search on `/` or `/threat-intelligence/` shows one request for the script, one for the index, and nothing that was typed;
* after the next Research sync the `etag` is another one.

## Take it back

```sh
python3 deploy/site-search/package.py rollback --site SITE --backup NEW_DIR
```

Then reload PHP-FPM. Every file is what it was. The option with the kept index stays and nobody reads it; `wp --path=SITE option delete cyberdat_exposure_index` removes it.

## For developers

`manifest.json` comes from git: `build.py`, and `build.py --check` in the tests. `tests/site-search-package.test.py` installs and rolls back on a copy, `tests/site-search.test.py` runs a
real WordPress, `tests/exposure-search.test.cjs` the rules of the search, `tests/site-search-browser.test.cjs` the block in a browser.

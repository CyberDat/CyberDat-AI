# Guides: the section, its pages and six guides — one installation package

For Codex. Staging only, and **the installation needs the owner's word**. 65 files of the theme `cyberdat`, which becomes `Version: 1.13.0`; 59 of them are new, none is removed.
Plugins, other articles, settings, the worker on the PC and nginx stay as they are. It installs on cceb05635aafb2e73e593d357663b3a7daa357ea, that is after `legal-pages`.
Anything else is reported as `CHANGED` and nothing is written. The package `topic-identity` changes the plugin only: it may be installed before or after this one.

## What it brings

* `/guides/`: a head with a moving picture like the other sections, and a card for each published guide. `/guides/SLUG/`: a page of its own for a guide, with contents beside the
  text, a Copy button at each command and "Read next". A guide that has the address `/SLUG/` today moves below `/guides/`; the old address leads there (301). Addresses of news stay.
* `[guide_picture name="..."]` in a text puts a picture of `inc/guides.json` there. An unknown name gives nothing.
* Title, description, card picture, canonical, breadcrumbs, `TechArticle` and `CollectionPage` for search engines. All of it is given to Rank Math by filters; **its settings are not
  saved**, and no guide gets a noindex of its own, so nothing wrong can move to production with the database.
* Links from the pages of three tools to their guides, as soon as the guide is out.
* The guides are ordinary posts of the format `guides`. They are not in News, in the Content Queue or in Telegram: those read other tables.

## Install: files first, guides second

```sh
git init -q guides && cd guides
git fetch -q --depth 1 https://github.com/CyberDat/CyberDat-AI.git <commit> && git -c core.autocrlf=false checkout -q FETCH_HEAD
git rev-parse HEAD                                                 # prints the same commit
python3 deploy/guides/package.py check --site SITE                 # 59 new, 6 known, no CHANGED
python3 deploy/guides/package.py apply --site SITE --backup NEW_DIR # NEW_DIR must not exist yet
python3 deploy/guides/package.py check --site SITE                 # 65 installed
```

Reload PHP-FPM if OPcache does not check timestamps. Then the guides, as the user that owns the site, with the login of an administrator:

```sh
wp --path=SITE --user=ADMIN eval-file deploy/guides/guides.php check              # what would be added; writes nothing
wp --path=SITE --user=ADMIN eval-file deploy/guides/guides.php apply NEW.json     # NEW.json must not exist yet; keep it for the way back
wp --path=SITE --user=ADMIN eval-file deploy/guides/guides.php check              # six times "there", nothing missing
```

* A guide that is there stays as it is, whatever an editor made of it, also in the trash. A second `apply` only adds what is missing.
* Another post at the address of a guide stops the command before anything is written. Tell the owner.
* **Production refuses** every guide with `"owner_tested": false` in `inc/guides.json`. Today these are all six. The owner changes the value after trying out the steps.
* The command empties the sitemap cache of Rank Math by type (`1`, `page`, `post`, `editorial_format`); it never calls it without a type.

## Check

* `grep '^Version:' SITE/wp-content/themes/cyberdat/style.css` prints `Version: 1.13.0`;
* `/guides/` and the six pages below it answer 200; `/read-email-headers/` answers 301 to `/guides/read-email-headers/`; `/guides/page/2/` answers 404; a story of News has its old address;
* `/guides/` has six cards and "6 guides"; the menu has "Guides"; the home page has the block "Guides & Learning";
* each page has one `<h1>`, one `description`, `og:image` with 1200 x 630 and one canonical; staging still says `noindex`;
* `/post-sitemap.xml` lists the six guides; `/guides/` stands in `/editorial_format-sitemap.xml` or, where that one is switched off, in `/page-sitemap.xml`;
* `/tools/email-header-analyzer/` links `/guides/read-email-headers/`; `/guides/` and a guide show no error in the console of the browser.

## Take it back: guides first, files second

```sh
wp --path=SITE --user=ADMIN eval-file deploy/guides/guides.php rollback NEW.json
python3 deploy/guides/package.py rollback --site SITE --backup NEW_DIR
```

Then reload PHP-FPM. Every file is what it was, and the guides and their pictures are gone. A guide somebody edited since stops the first command: look at it first.

## For developers

`manifest.json` comes from git: `build.py`, and `build.py --check` in the tests. `tests/guides-package.test.py` installs and rolls back on a copy, `tests/guides.test.py` runs a real
WordPress, `tests/guide-scenes-browser.test.cjs` draws every picture in a browser. The texts beside this file are only the first version; after the installation the one in the database counts.

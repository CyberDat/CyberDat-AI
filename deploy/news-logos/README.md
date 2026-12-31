# Logos in News, names on covers, the home page — one installation package

For Codex. Staging only, and **the installation needs the owner's word**. The package changes the plugin `cyberdat-content` and the theme `cyberdat`
(1.10.2). It installs on 1e3bee43fc9107c4aa93f6734a0a880193dc856f, the state after the package `small-fixes`. Anything else is reported as `CHANGED` and
nothing is written. No table, no option, no service, no change of the C2 contract, the worker stays as it is.

## What is new

1. **The logo of the company in News and on the home page.** The big story shows it above the labels, a card in the lower left corner of its picture. It is
   the file the approved cover of that article was drawn with. No logo on the cover: nothing is shown. The address is the one of the published picture
   with `rendition=logo`; it answers 404 for everything that is not published.
2. **The browser's translation** reads better: sentences and headlines have no `translate="no"` any more. Closed are only `pre` and `code`, the cells with
   component and versions in the table, and CVE, product, "Fixed in" and CWE in the side card. The texts for Telegram and their hash are the same.
3. **The name on the cover has its company**: "PaperCut MF", "Apache HTTP Server", "Liferay Portal and DXP". It comes from vendor and product of the
   article; a product that has its company in its name stays as it is. Covers of approved and published articles are not touched. The cover of a waiting
   draft is drawn again by itself, with its background, line and template, before the Content Queue or Telegram shows it. The message in Telegram gets the
   new picture and new buttons within a round or two, the stored translation stays, one press is enough.
4. **The home page shows the real articles.** The lead is the newest story of News, Cybersecurity or AI. The mark Featured Story counts for the first 24
   hours after the story came out. The Briefing takes the next five, with the label Cybersecurity or AI. The block AI Security is now AI News and links to
   `/news/ai/`. No story stands twice, and a block without stories is not there.
5. **Other places that looked for the format "news" or for posts only**: Topics, Latest stories below an article, the stories of "Am I affected?", the RSS
   feeds of the site and of News, the menu mark and the type `NewsArticle` in the structured data. They know articles of the worker and AI News now.

## Install

Not while a C2 job is claimed: the PC writes from 00:00 to 10:00 Europe/Berlin.

```sh
git init -q news-logos && cd news-logos
git fetch -q --depth 1 https://github.com/CyberDat/CyberDat-AI.git <commit> && git -c core.autocrlf=false checkout -q FETCH_HEAD
git rev-parse HEAD                                                      # prints the same commit
python3 deploy/news-logos/package.py check --site SITE                  # 27 known and 1 missing, no CHANGED
python3 deploy/news-logos/package.py apply --site SITE --backup NEW_DIR # NEW_DIR must not exist yet
python3 deploy/news-logos/package.py check --site SITE                  # 28 installed
```

Reload PHP-FPM if OPcache does not check timestamps. **Restart `cyberdat-content-telegram-work.service`**: it is a long WP-CLI process, has the old files in
memory and is the one that draws the covers of waiting drafts again. Empty the page cache and the sitemap cache of Rank Math, if they are on.

`template-parts/home/ai-security.php` of the theme stays on the server, without a caller. The package deletes nothing.

## Check

As a visitor:

* `/`: the lead and The Briefing are the newest real articles, no SAMPLE DATA above them, none twice, logos in the corner of the pictures;
* `/news/`, `/news/cybersecurity/`, `/news/ai/`: the logo above the labels of the big story and on the cards;
* the address of a logo from the page answers `200 image/png`; the same address with `job=` of a waiting draft answers `404`;
* `/feed/` and `/news/feed/` have the newest articles, AI News among them;
* `/sitemap_index.xml` of Rank Math: articles and AI News are both in it. If there is no `ai_news-sitemap.xml`, switch it on in Rank Math → Sitemap →
  AI News, with the owner's word. This could not be tried on the local stand.

As the owner, without approving anything:

* a waiting draft whose product had no company on its cover: the card in the Content Queue shows the longer name, the journal has `c2_cover_renamed`, and
  the message in Telegram has the same picture, still with its Russian text. With several drafts a page may take some seconds once;
* `wp cyberdat-content telegram-status` as before the installation.

## Take it back

`python3 deploy/news-logos/package.py rollback --site SITE --backup NEW_DIR`, then reload PHP-FPM and restart the service as above. The files are what they
were, byte for byte. Covers that were drawn with the longer name stay as pictures of their drafts, and the older plugin can approve them.

## For developers

`manifest.json` comes from git: `build.py`, and `build.py --check` in the tests. `tests/news-logos-package.test.py` installs and rolls back on a copy,
`tests/home-stories.test.php` has the choice of the stories, `tests/theme-translate.test.php` the marks, `tests/content-c2-cover.test.php` the names,
`tests/content-c2-cover-wp.test.php` the address of the logo, `tests/content-c2-one-button.test.php` and `tests/content-c2-telegram-approval.test.php` the
covers of waiting drafts. The stand, whose articles come out the way the site publishes them, without a format:

```sh
QUEUE_PORT=8110 QUEUE_NAME=cyberdat-news-logos QUEUE_SEED=seed-news-logos.php sh preview/queue/up.sh NEW_DIR/wp-content/plugins COMMIT
SHOW=11 AI=0 php /repo/preview/queue/seed-news-logos.php   # in its web container: only so many articles, here without AI News
```

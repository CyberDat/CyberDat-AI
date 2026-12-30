# Local WordPress for theme work

A throw-away WordPress with the theme of this checkout, test posts and all tool pages. It listens on 127.0.0.1
only, sends no mail and makes no outgoing WordPress requests. Nothing here is installed on staging or production.

```sh
cd preview/local
export CD_LOCAL_PASSWORD="$(openssl rand -hex 16)"      # used only inside these containers
docker compose up -d --wait db web
docker compose run --rm cli bash /preview/local/setup.sh
# http://127.0.0.1:8096/
docker compose down -v                                  # removes everything
```

* `fixture.php` builds the Research projection with the plugin's own `cdra_dashboard_model()`: the CISA KEV rows come from
  the official snapshot in `preview/kev`, the NVD and advisory rows are synthetic and say so in their titles.
* `mu-plugin.php` hands that projection to the theme and stands in for three plugin functions that staging has and this
  repository does not. `wp option update cd_local_state empty` switches to "no data", `stale` ages the KEV copy.
* `fetch-c2.sh` (run it before `setup.sh`) copies the content plugin and its public synthetic examples of `ccbcc36` into
  `c2/` (not in git). `/c2-story/` and `/c2-group/` are then rendered by the plugin's own `cdca_article_render()` through
  `single-c2-article.php`. The score 9.8 of the first one is taken from the text of its synthetic source.
* A draft of this PC: put `{"document": …, "snapshot": …}` as `c2/drafts/NAME.json` (not in git, never commit one), with its cover as
  `NAME.webp`, then `wp eval-file /preview/local/seed-drafts.php` makes `/draft-NAME/`; `?approved=1` shows it as an approved article.
* `wp eval-file tests/theme-menu.test.php` checks the marked menu item, also for links written as `?page_id=N`.
* `wp eval-file /preview/local/section.php N` shows exactly N stories in Learning and in the topic Basics, `all` restores.
* AI News: `node preview/local/fetch-ai-news.cjs <prototype output directory> [file with changes]` copies the five prototype stories and covers into
  `ai-news/` (not in git); `setup.sh` activates the plugin and publishes them. `wp eval-file /preview/local/ai-news-test.php`
  checks the plugin, `ai-news-states.php full` adds synthetic stories, `empty` parks all of them, `clean` goes back.
* `covers/` (not in git) may hold `*.jpeg` test covers; without them the posts show the empty cover.
* A second stand beside the first: `export CD_LOCAL_NAME=cyberdat-news-live CD_LOCAL_PORT=8097 CD_LOCAL_NOW=today` before the commands above.
  `CD_LOCAL_NOW=today` moves the days of the fixture so that the newest record is of today.
* `analytics-db.php` (run by `setup.sh`) fills the tables of the Research plugin from the same fixture, so that the records window and
  its counts come from the plugin's real queries.
* `wp eval-file /preview/local/news-states.php N` shows News with exactly N synthetic stories (`N long`, `N nocover`, `N small`), `all` restores.
  `list` publishes `covers/stories.json`, with the pictures beside it. `tests/news-list-browser.test.cjs` checks each of these states.
* `tests/news-live-browser.test.cjs` checks News, the live lists and the figures on the stand.
* CVSS Calculator: `export CD_LOCAL_HOSTS=raw.githubusercontent.com,services.nvd.nist.gov` lets the stand read the two official CVE
  addresses of `inc/cvss-lookup.php`; without it the search says that the official records did not answer.

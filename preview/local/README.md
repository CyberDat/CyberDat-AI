# Local WordPress for theme work

A throw-away WordPress with the theme of this checkout, test posts and all eleven tool pages. It listens on 127.0.0.1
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
* `fetch-c2.sh` (run it before `setup.sh`) copies the content plugin and its public synthetic examples of `d699415` into
  `c2/` (not in git). `/c2-story/` and `/c2-group/` are then rendered by the plugin's own `cdca_article_render()` through
  `single-c2-article.php`. The score 9.8 of the first one is taken from the text of its synthetic source.
* `wp eval-file /preview/local/section.php N` shows exactly N stories in Learning and in the topic Basics, `all` restores.
* AI News: `node preview/local/fetch-ai-news.cjs <prototype output directory>` copies the five prototype stories and covers into
  `ai-news/` (not in git); `setup.sh` activates the plugin and publishes them. `wp eval-file /preview/local/ai-news-test.php`
  checks the plugin, `ai-news-states.php full` adds synthetic stories for the blocks that need more data, `clean` removes them.
* `covers/` (not in git) may hold `*.jpeg` test covers; without them the posts show the empty cover.

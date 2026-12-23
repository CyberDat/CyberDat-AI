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
* `covers/` (not in git) may hold `*.jpeg` test covers; without them the posts show the empty cover.

# The Content Queue on this PC

<http://127.0.0.1:8099/wp-admin/admin.php?page=cyberdat-content>. Only this PC can open it, whoever opens it is the owner. All articles
and pictures are synthetic; no mail, no cron, no way out to the internet.

```sh
C2_VENDOR=/path/to/composer/vendor sh preview/queue/up.sh ~/queue-stand            # the plugin that is on staging, in a new directory
python3 deploy/queue-edit/package.py apply --plugins ~/queue-stand --backup ~/queue-stand-backup
python3 deploy/queue-edit/package.py rollback --plugins ~/queue-stand --backup ~/queue-stand-backup
```

`seed.php` fills it from the beginning: two drafts of document 8, one each of documents 6, 5 and 4, a topic without a draft. Stop:
`docker compose -p cyberdat-queue-edit stop`; remove with its data: `docker compose -p cyberdat-queue-edit down -v`.

`seed-source.php` fills the stand with articles whose source changed after they were written, and with jobs that wait for new material:
`docker compose -p cyberdat-source-changed exec -T -u www-data web php /repo/preview/queue/seed-source.php`.

A second stand beside it, with another theme: `QUEUE_PORT=8098 QUEUE_NAME=cyberdat-queue-rewrite QUEUE_THEME=/path/to/theme sh preview/queue/up.sh …`.

`QUEUE_SEED=seed-one-button.php` fills the stand of the one button: publication is on, Cybersecurity and AI News wait as Draft Ready and In Review,
one draft has a line that does not fit on the cover, one was approved while publication was off. The timer by hand, from this folder:
`docker compose --env-file STAND/stand.env run --rm -T cli wp cyberdat-content publication-tick`.

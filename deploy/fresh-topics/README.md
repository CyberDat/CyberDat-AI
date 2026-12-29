# Fresh topics only, and versions as they stand in the table: installation package of the plugin

For Codex. Package `fresh-topics-20261229.1`, on top of the plugin `75a5d5709560bacc87539c0851c2c12286e0b0ca` (article-explained).
**The installation needs the owner's word.** Everything was tested locally; nothing is installed anywhere.

Only files of the plugin `cyberdat-content` change. No table, no migration, no option, no network gate, no timer or unit, no theme,
nothing of `main` or production. The contract with the worker stays `70e39a72eb7abb68`; the worker is not touched.

What is new:

* **Fresh topics.** The automatic import takes a topic only while it is at most 7 days old. A CVE of CISA KEV counts from the day CISA
  added it (`dateAdded`), any other CVE from its first official publication, a record without a CVE from its own date. A fresh news item about
  an old CVE is an old topic. The newest topics come first. The number is `candidate_age_days` in
  `resources/c2/auto-import/policy.json` (source: `schemas/content-agent-c2/auto-import/policy.json`), and nowhere else.
* **Journal.** A topic that is refused for its age is written once to the assessment audit: `skipped`, `TOPIC_TOO_OLD` or
  `TOPIC_NO_DATE`, with the date that decided. The limit of 6 a day, midnight in Berlin, "Написать заново" and existing jobs are as before.
* **Versions.** The table, "Fixed in" and FIX on the cover have one source, `includes/version-view.php`. Whole builds (15.5.5-014), builds
  with their branch (14.1-72.61), words instead of signs (1.74.2 before 1.83.7), a product name in "Component". Frozen inputs, stored
  versions, published pages and covers that are built already keep every byte: the wording is made when a page or a cover is made.
* **Cover.** A list of fixes that has no room on the cover reads "FIX: SEE THE TABLE". Before, such a cover could not be built.

## Install

Not in the windows 06:15–07:00, 12:15–13:00 and 18:15–19:00, and not while a C2 job is claimed. Take the package from GitHub by its commit:

```sh
git init -q fresh-topics && cd fresh-topics
git fetch -q --depth 1 https://github.com/CyberDat/CyberDat-AI.git <commit> && git -c core.autocrlf=false checkout -q FETCH_HEAD
git rev-parse HEAD      # prints the same commit
python3 deploy/fresh-topics/package.py check --plugins /path/to/wp-content/plugins      # must say: base
python3 deploy/fresh-topics/package.py apply --plugins /path/to/wp-content/plugins --backup /path/to/new-backup-dir
python3 deploy/fresh-topics/package.py check --plugins /path/to/wp-content/plugins      # must say: installed
```

`check` stops when any file of the plugin differs from the base. Do not force it: compare that file first. A failure in the middle
puts the old files back by itself. Reload PHP-FPM if OPcache does not check timestamps.

## Roll back

```sh
python3 deploy/fresh-topics/package.py rollback --plugins /path/to/wp-content/plugins --backup /path/to/that-backup-dir
```

The data stay, the worker needs nothing. If the package `vendor-bulletins` was installed on top, roll that one back first.

## For developers

`tests/content-c2-version-view.test.php` holds the forms of versions, `tests/lib/content-c2-fresh-topics-native.php` the choice of topics.
`manifest.json` holds the SHA-256 of every plugin file before and after; `build_manifest.py` writes it from git, `--check` compares. The
file work is done by `deploy/c2-import-coverage/package.py`.

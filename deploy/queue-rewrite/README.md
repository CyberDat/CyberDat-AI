# "Написать заново" in the Content Queue: installation package of the plugin

For Codex. Package `queue-rewrite-20261228.1`, on top of the plugin `0e665242a1907e4ea0d611cedf440bb418f999e8` as it stands on staging.
**The installation needs the owner's word.** Everything was tested locally; nothing is installed anywhere.

Only files of the plugin `cyberdat-content` change. No new table, no migration, no new option, no change of the contract with the worker, of
the network gate, of timers and units, `main` or production. The text size of the queue is in the theme: branch
`feat/queue-rewrite-theme`, `deploy/news-live` (independent, either may go first).

What is new for the owner:

* The button "Написать заново" replaces "Queue for generation" on articles that have a draft: Draft Ready, In Review, Rejected, and queued
  ones that wait for a person. Not on approved, scheduled and published ones, and not while the worker writes. It asks for the reason (a
  draft) and for a confirmation.
* The source in Research is the same: in one transaction the old input is frozen again under the next revision, attempts start from
  zero, the block is gone. The next claim takes the job.
* The source changed: the press is kept as a request, and the next cycle of the automatic import (every 15 minutes, also when the import is
  switched off) collects the material with its own steps and limits. The six new topics of a day are not touched. The status stays until
  that has succeeded; a refusal stands on the card in Russian.
* The new article is the next version. Older versions, covers, decisions and the history stay. An approval never moves to it.
* The page: a server row that packs the fixes of several branches ("2.11.3, 2.10.12, 2.9.17") gives way to rows of the article that take it
  apart; more than four versions in "Fixed in" become "See the table"; a condition in our own words stands below the table without a
  prefix; the title of a source is the heading of the bulletin, without "¶", menu sections and the name of the site.

Jobs #14–#19 are not touched by the installation; nothing is written again unless somebody presses the button or names the job.

## Before you start

- Not in the windows 06:15–07:00, 12:15–13:00 and 18:15–19:00, and not while a C2 job is claimed.
- **This package goes first, the worker `fix/writer-night` after it.** The other way round the new rows would stand beside the packed row.
- Take the package from GitHub by its commit, into a new directory on the server:

```sh
git init -q queue-rewrite && cd queue-rewrite
git fetch -q --depth 1 https://github.com/CyberDat/CyberDat-AI.git <commit> && git -c core.autocrlf=false checkout -q FETCH_HEAD
git rev-parse HEAD      # prints the same commit
```

## Install

```sh
python3 deploy/queue-rewrite/package.py check --plugins /path/to/wp-content/plugins      # must say: base
python3 deploy/queue-rewrite/package.py apply --plugins /path/to/wp-content/plugins --backup /path/to/new-backup-dir
python3 deploy/queue-rewrite/package.py check --plugins /path/to/wp-content/plugins      # must say: installed
```

`check` stops when any file of the plugin differs from the base. Do not force it: compare that file first. A failure in the middle
puts the old files back by itself. Reload PHP-FPM if OPcache does not check timestamps.

Then look, without pressing anything: the Content Queue opens, the jobs #14–#19 look as before, a draft shows "Написать заново". On the
command line, for a list of jobs, first without any change:

```sh
wp cyberdat-content c2 rewrite 473 474 475 476 477 478 --dry-run
wp cyberdat-content c2 rewrite 473 474 --reason=facts --words="the table"        # only on the owner's word
```

The command needs the same user and environment as the other `c2` commands. It answers with one JSON line per call: `queue` (taken
from the old input at once), `collect` (waits for the next import cycle) or `no` with the reason.

## Roll back

```sh
python3 deploy/queue-rewrite/package.py rollback --plugins /path/to/wp-content/plugins --backup /path/to/that-backup-dir
```

The data stay: versions written since are ordinary versions, a job queued by the button is claimed under the old plugin too. Requests
that still wait (`cdca_c2_receipts`, operation `rewrite_ask`) lie still until this package is back.

## For developers

`includes/c2/rewrite.php` holds the rules, `CDCA_C2_Auto_Import::recollect()` the collecting. `manifest.json` holds the SHA-256 of every plugin
file before and after; `build_manifest.py` writes it from git, `--check` compares. The file work is done by
`deploy/c2-import-coverage/package.py`. Local stand: `preview/queue/README.md`.

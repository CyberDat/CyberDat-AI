# The owner corrects articles in the Content Queue: installation package of the plugin

For Codex. Package `queue-edit-20261227.1`, on top of the plugin `a0799a89b8198d860765c11755b596fc9bdd6d19` as it stands on staging.
**The installation needs the owner's word.** Everything was tested locally; nothing is installed anywhere.

Only files of the plugin `cyberdat-content` change. The theme is not part of the package and is not looked at. No new table, no
migration, no new option, no change of the contract with the worker, of the network gate, of units, `main` or production.

What is new for the owner:

* Pressing a headline, a paragraph or a list item of a draft (document 8, status `draft_ready` or `in_review`) opens it for a
  correction. Several places are saved as one new version. The version table, the facts and the sources cannot be edited.
* The archive of versions has the button "Вернуть эту версию". It makes a new version too; nothing is ever changed in place.
* The server repeats its checks after every saving. What the source does not say gets a yellow mark, it is not refused.
* The chosen background, the cover and its approval go along to the new version if the correction leaves alone what the cover shows.
  Otherwise the cover is built again on the same background and needs a new approval.
* A refusal and a rewriting ask for a reason.
* Every corrected place is kept as "was, now", with the person, the time, both versions, and whether it may be used for training.

Versions of the owner do not count against the 10 versions of the worker.

## Before you start

- Not in the windows 06:30, 12:30 and 18:30, and not while a C2 job is claimed.
- Take the package from GitHub by its commit, into a new directory on the server:

```sh
git init -q queue-edit && cd queue-edit
git fetch -q --depth 1 https://github.com/CyberDat/CyberDat-AI.git <commit> && git -c core.autocrlf=false checkout -q FETCH_HEAD
git rev-parse HEAD      # prints the same commit
```

## Install

```sh
python3 deploy/queue-edit/package.py check --plugins /path/to/wp-content/plugins      # must say: base
python3 deploy/queue-edit/package.py apply --plugins /path/to/wp-content/plugins --backup /path/to/new-backup-dir
python3 deploy/queue-edit/package.py check --plugins /path/to/wp-content/plugins      # must say: installed
```

`check` stops when any file of the plugin differs from the base. Do not force it: compare that file first. A failure in the middle
puts the old files back by itself. Reload PHP-FPM if OPcache does not check timestamps.

Then look, without saving anything: the Content Queue opens, the jobs #14–#19 look as before, a draft of document 8 shows the blue line
"Чтобы исправить текст, нажмите…".

## Roll back

```sh
python3 deploy/queue-edit/package.py rollback --plugins /path/to/wp-content/plugins --backup /path/to/that-backup-dir
```

The data stay: versions written by the owner remain ordinary versions, and the kept corrections and reasons remain in `cdca_c2_receipts`
(operations `owner_edit`, `owner_back`, `owner_reason`). Under the old plugin:

* the text of an owner's version is shown like any other, but its background and cover are not found, because the old plugin knows
  pictures only for the version the worker drew them for. The article cannot be approved until this package is back;
* the owner's versions count against the limit of 10 again.

After a new `apply` everything is there again.

## For developers

`manifest.json` holds the SHA-256 of every plugin file before and after; `build_manifest.py` writes it from git, `--check` compares.
The file work is done by `deploy/c2-import-coverage/package.py`. Local stand with the old plugin and this package: `preview/queue/README.md`.

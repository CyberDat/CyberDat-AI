# An article whose source changed can be approved — one installation package

For Codex. Staging only, and **the installation needs the owner's word**. It changes the plugin `cyberdat-content` and nothing else.
It installs on 36ac6cd965e35ec5329fa69f09e2e8d46efae207, the state after the package `cover-logos`. Anything else is reported as
`CHANGED` and nothing is written.

## What is new

NVD and CISA complete a fresh record for days. Until now every such edit stopped the article: `research_changed` at the approval,
`INPUT_CHANGED` in the queue.

* **Approval.** Refused only when a record is out of Research, rejected or archived there, when the CVE is withdrawn (`vuln_status` Rejected),
  or when the article says CISA KEV and the CVE is not listed any longer. The reason is a Russian sentence on the card of the article.
* **Note above Human decision.** «После написания источник обновился» with up to five rows, was → now, each with its source: score, CWE,
  versions, due date of CISA, a new bulletin, the description. The text of the article is never changed by it.
* **Queue.** A technical change (priority, metadata, order) goes out to the worker as it is. After a real change the cycle of the automatic import
  collects the material again by itself, with the limits it had, and takes no place of the day's limit. A reason to refuse makes the job Rejected with
  that reason. A job set aside never holds the ones behind it. Jobs that stand with `INPUT_CHANGED` now go the same way in the first cycle.
* **A finished article** is accepted when its record changed while the PC wrote; only the reasons above refuse it.

The checks of the frozen material (hashes, seal, manifest), the C2 contract, the worker, "Write again", AI News, investigations, the slots, the network
gate and the timers did not change. No new table, no new address. The pilot jobs #14–#19 are not of the kind the cycle looks at.

## Install

Not while a C2 job is claimed: the PC writes from 00:00 to 10:00 Europe/Berlin.

```sh
git init -q source-changed && cd source-changed
git fetch -q --depth 1 https://github.com/CyberDat/CyberDat-AI.git <commit> && git -c core.autocrlf=false checkout -q FETCH_HEAD
git rev-parse HEAD                                                          # prints the same commit
python3 deploy/source-changed/package.py check --site SITE                  # 9 known and 2 missing, no CHANGED
python3 deploy/source-changed/package.py apply --site SITE --backup NEW_DIR # NEW_DIR must not exist yet
python3 deploy/source-changed/package.py check --site SITE                  # 11 installed
```

Then:

1. Reload PHP-FPM if OPcache does not check timestamps.
2. Note the jobs that are blocked now (read only):
   `wp db query "SELECT j.id,j.status,m.blocked FROM wp_cdca_jobs j JOIN wp_cdca_c2_jobs m ON m.job_id=j.id WHERE m.blocked='INPUT_CHANGED'"`.
3. Wait for one cycle of `cyberdat-content-c2-import.timer`. Its answer has a new list `sources`: `queued` (the change was technical), `asked` (new
   material is collected, the answer is in `rewritten`), `rejected` (with the reason on the card), `error:…` (send it to the owner). Run the query again.
4. Open a draft in the Content Queue whose record changed: the note stands above Human decision. **Approve nothing**, that is for the owner.

Articles frozen before this package have no list of the NVD versions in their material. For them the row "affected versions" appears only when the NVD
record itself came later.

## Roll back

```sh
python3 deploy/source-changed/package.py rollback --site SITE --backup NEW_DIR
```

The files are what they were, byte for byte. Nothing in the database has to go back: jobs that were collected again keep their new material, and
the older plugin reads it.

## For developers

`manifest.json` comes from git: `build.py`, and `build.py --check` in the tests. `tests/source-changed-package.test.py` installs and rolls back on
a copy, `tests/content-c2-source-change.test.php` has every case of the approval, the note and the queue, for one CVE and for a bulletin with two,
`tests/content-c2-store.test.php` the accepting through the door of the worker. `preview/queue/seed-source.php` fills the local stand.

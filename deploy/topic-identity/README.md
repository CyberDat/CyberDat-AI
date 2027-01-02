# Fresh KEV topics — one installation package

For Codex. Staging only, and **the installation needs the owner's word**. 27 files of the plugin `cyberdat-content`, none new, none removed. The theme, stored articles, the
worker on the PC, protocol 2.5, nginx and the database tables stay as they are. It installs on cceb05635aafb2e73e593d357663b3a7daa357ea, that is after `legal-pages`. Anything else is
reported as `CHANGED` and nothing is written.

## What it brings

* The record of the CVE Program decides whose product it is. When KEV and CPE name a product differently, the name of KEV counts only if `affected` of the record of this very
  number holds the same name. Same means equal after case, spaces, `_`, `-`, the vendor in front, an abbreviation in brackets at the end and one general word at the end
  (appliance, software, firmware, device, series, products). Nothing approximate. A record of another CNA confirms the name only; it never becomes a source of the article.
* A vendor page without the CVE number is no bulletin of this CVE. Two entries about one product with one KEV date and no common bulletin give one article.
* Two kinds of official advisory, both **off** until somebody switches them on: `github-advisory` and `cisa-csaf`. Each is read only if the record of the CVE itself links it.
* Trellix is a known owner of CVE numbers, but its topics wait (`CNA_WAITS_FOR_WORKER`): the worker b9e5b73 does not know this row and would refuse the job.
* Stories about Drupal no longer carry the advice about the installer, which belongs to another vulnerability.
* A new list of investigation publishers starts with ten of 25. **A setting that is stored already, as on staging, is not touched.**
* Revision `c2-product-identity/4`: refused topics are looked at again in the next cycle. Decisions of the owner and the journal stay.

## Install

First `wp --path=SITE option get cdca_c2_investigation_publishers`. If this option does not exist, stop and ask the owner: then the new default applies and only ten publishers are read.

```sh
git init -q topic-identity && cd topic-identity
git fetch -q --depth 1 https://github.com/CyberDat/CyberDat-AI.git <commit> && git -c core.autocrlf=false checkout -q FETCH_HEAD
git rev-parse HEAD                                                           # prints the same commit
sudo systemctl stop cyberdat-content-c2-import.timer                         # wait until cyberdat-content-c2-import.service is inactive
python3 deploy/topic-identity/package.py check --site SITE                   # 27 known, no CHANGED
python3 deploy/topic-identity/package.py apply --site SITE --backup NEW_DIR  # NEW_DIR must not exist yet
python3 deploy/topic-identity/package.py check --site SITE                   # 27 installed
```

Reload PHP-FPM if OPcache does not check timestamps, and `sudo systemctl restart cyberdat-content-telegram-work.service`, which holds the old code in memory.

The network gate, as its own step. Without it the two new sources cannot be read; everything else works:

```sh
python3 deploy/topic-identity/gate_patch.py check --file GATE.php
python3 deploy/topic-identity/gate_patch.py write --file GATE.php --out GATE.new.php
php -l GATE.new.php && diff GATE.php GATE.new.php                            # one added block, nothing else
```

Keep a copy of the old file, then put the new one in its place with the same owner and mode. `STAGING_SAFETY_BASE_DRIFT` means the file is not the known one: stop.

Then the menu "Story sources": switch on `github-advisory` and `cisa-csaf`, leave every other box as it is, save. `cve-program` has to be on already; without it no name is confirmed. Start the timer again:
`sudo systemctl start cyberdat-content-c2-import.timer`.

## Check

* "Story sources" lists the two new names and the page opens without an error;
* `wp cyberdat-content c2 auto assess --research=ID` for a refused topic shows `c2-product-identity/4` and a new answer. It writes no job;
* the first cycles read at most two topics each, so the refused ones come back over several cycles. The daily limit of the owner holds;
* the journal shows `CNA_WAITS_FOR_WORKER` for Trellix, and no `IDENTITY_POLICY_UNAVAILABLE`;
* the worker on the PC takes the next job as before.

## Trellix, later

Only after the worker on the PC has the row of Trellix: `wp option update cdca_c2_cna_ready trellix`. Before that every such job would be refused. Back: `wp option delete cdca_c2_cna_ready`.

## Take it back

```sh
sudo systemctl stop cyberdat-content-c2-import.timer
python3 deploy/topic-identity/package.py rollback --site SITE --backup NEW_DIR
sudo systemctl restart cyberdat-content-telegram-work.service
sudo systemctl start cyberdat-content-c2-import.timer
```

First switch `github-advisory` and `cisa-csaf` off in "Story sources" and put the old gate file back. Articles made meanwhile stay. Rows of the journal stay as well.

`manifest.json` comes from git: `build.py`, and `build.py --check` in the tests. `tests/topic-identity-package.test.py` installs and rolls back on a copy and asks the gate.

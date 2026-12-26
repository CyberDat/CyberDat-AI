# C2 stories: one installation package

For Codex. It brings the plugin, the worker and the network gate to release `c2-drafts-20261225.10` in one go. The owner approved
the address list in [SOURCE-DOMAINS-5.md](../../docs/content-agent-c2/SOURCE-DOMAINS-5.md) on 24 December 2026. **The
installation itself still needs the owner's word.** Everything was prepared and tested locally; nothing is installed anywhere.

It takes the place of `c2-drafts-20261225.9`, `.8`, `.7`, `.6` and `c2-drafts-20261224.5`, which stay as spares. New in `.8`: articles about
vulnerabilities from 300 words, no article without "How the attack works", and the second stream
[investigations](../../docs/content-agent-c2/INVESTIGATIONS.md), **switched off**. New in `.9`, investigations only: one article tells one
attack, 25 publishers instead of five, a stricter selection of posts. New in `.10`, investigations only: the first line
names the publisher and the day of publication and no period of the attack; a date or a total stands in the text only as the report has it.
The articles about vulnerabilities are the same as in `.8`. Install one of them, never parts of two: the plugin and the worker of one package belong together.

The archive `c2-drafts-20261225.10.zip` holds all parts. `RELEASE.json` in it names the exact commits, `SHA256SUMS` every file.

| Part | In the archive | Live now | After the installation |
|---|---|---|---|
| Plugin `cyberdat-content` | `wp-content/plugins/cyberdat-content/` (changed files only) | `d699415` | `plugin_commit` in `RELEASE.json` |
| Worker (owner's PC) | `worker/c2-worker.bundle` | `2a15dd6` | `worker_commit` in `RELEASE.json` |
| Network gate of staging | written by `egress_patch.py` | nine hosts | the approved list of registry /5, and the publishers of the owner's list of investigations |

| Script | Purpose |
|---|---|
| `package.py` | check, install and roll back the plugin files |
| `egress_patch.py` | write a patched copy of the network gate |
| `INVESTIGATION-ADDRESSES.md` | the addresses of the 25 publishers the patched gate opens |
| `verify.py` | check every part after the installation |
| `manifest.json` | SHA-256 of every plugin file before and after |
| `bundle.py`, `build_manifest.py` | developer tools that build this package |

No database migration, no change of the theme, Research or systemd units. One new option, written only when the owner saves the
list of publishers. The first claim of the new worker on the old plugin is refused once (HTTP 400) and repeated without the new
word: that is expected. Main and production are not part of it.

## Before you start

- Not in the windows 06:30, 12:30 and 18:30, and not while a C2 job is claimed.
- Unpack the archive into a new directory. All commands below run in `deploy/c2-import-coverage` of that directory.
- `python3 verify.py package` must say `archive  complete`.

## Order

The order matters: a job frozen by the new plugin can only be read by the new worker. The new worker also reads the old jobs.

### 1. Worker (owner's PC, PowerShell)

```powershell
cd "C:\Users\CyberDat\CyberDat Tools"
git status --short                      # must print nothing
git rev-parse HEAD                      # must start with 2a15dd6; write it down for the rollback
git fetch <archive>\worker\c2-worker.bundle refs/c2-package/worker
cd workers\content-c2
python -X utf8 -m c2worker serve-stop --config <config> --reason "update" --wait 600
git merge --ff-only FETCH_HEAD
python -X utf8 -m c2worker check --config <config>
python -X utf8 -m c2worker install --config <config>
Start-ScheduledTask "CyberDat C2 worker serve"
python <archive>\deploy\c2-import-coverage\verify.py worker --repo "C:\Users\CyberDat\CyberDat Tools" --sha <worker_commit>
```

Write down the line `contract ...` that `verify.py` prints.

### 2. Pause the import (server)

Pause the auto-import in the admin page "C2 auto-import" and wait until no import run is active.

### 3. Plugin (server)

```sh
python3 package.py check --plugins /path/to/wp-content/plugins      # must say: base
python3 package.py apply --plugins /path/to/wp-content/plugins --backup /path/to/new-backup-dir
python3 verify.py plugin --plugins /path/to/wp-content/plugins
```

`check` stops when any file differs from `d699415`. Do not force it: compare that file first. Reload PHP-FPM if OPcache does
not check timestamps. The line `contract ...` must be the same as on the PC. If it is not, roll back.

### 4. Network gate (server)

The must-use plugin that blocks outgoing requests on staging has its own host list. Without this step the new addresses stay
blocked and the stories stay cards.

```sh
python3 egress_patch.py check --file /path/to/current-gate.php
python3 egress_patch.py write --file /path/to/current-gate.php --out /path/to/new-gate.php
php -l /path/to/new-gate.php && diff /path/to/current-gate.php /path/to/new-gate.php
```

Back up the current gate, then replace it and run `python3 verify.py gate --file /path/to/installed-gate.php`.
`STAGING_SAFETY_BASE_DRIFT` means that the server has another version of the clause: merge the output of
`egress_patch.py clause` by hand and have it reviewed. The gate still applies to the same three WP-CLI commands and to tagged
HTTPS GETs only. It also opens `raw.githubusercontent.com/CVEProject/cvelistV5/main/cves/` for the records of the CVE Program, and the feeds and
articles of the investigation publishers ([addresses](INVESTIGATION-ADDRESSES.md)). Without the patch the server cannot reach the new
publishers.

### 5. Investigations stay off

Nothing to do. The switch is on the new page "C2 investigations" and belongs to the owner. Before switching it on, look at
`wp cyberdat-content c2 auto assess --investigations`: it reads the feeds, shows every decision and creates nothing.

### 6. Sources (owner)

The owner enables the approved entries in "Story sources", among them `cve-program`. New entries are off until then; without
`cve-program` no vendor record is read.

## Check after the installation

1. `wp cyberdat-content c2 auto assess --research=<id>` on CVE-2025-29927 (GitHub, HTML), CVE-2026-131524 (Cisco, CSAF) and
   CVE-2026-138442 (ServiceNow, CVE record). All three end with `FULL_FREEZE_PASS`. The command creates no job.
2. `VENDOR_STEP_LOST` is a new result: the vendor describes a step that could not be carried over. The record stays a card. Note
   the number, do not work around it.
3. Open "C2 auto-import", "C2 investigations" (OFF, 25 publishers), "PC wake windows" and "Story sources": no error, the numbers
   are plausible.
4. Resume the auto-import. The first passes read the waiting KEV records again, because the identity and registry revisions
   changed: at most two stories per pass, and the daily limit still applies.
5. Let the worker take **one** job and open the draft in the admin page: lists are shown as lists, commands as a block, the
   mark `SHORT_ON_FACTS` stands above a short article, nothing is published.
6. Tell the owner the result before the schedule goes on.

## Roll back

In reverse order; every step can be done on its own.

1. Pause the auto-import. Look for unfinished 2.5 jobs whose snapshot carries `derivation_policy`: the old plugin cannot read them.
   The same holds for jobs with the brief `cyberdat-content-investigation-brief/1`. Finish them first, or leave them closed and let
   the owner decide. Jobs and versions are never deleted.
2. Put the backup of the old network gate back.
3. `python3 package.py rollback --plugins /path/to/wp-content/plugins --backup /path/to/new-backup-dir`, then reload PHP-FPM.
   `package.py check` says `base`.
4. The new worker also works with the old plugin and needs no rollback. If it has to go back all the same:

   ```powershell
   cd "C:\Users\CyberDat\CyberDat Tools\workers\content-c2"
   python -X utf8 -m c2worker serve-stop --config <config> --reason "rollback" --wait 600
   git reset --keep 2a15dd606333b07db112d75813de663a0cd8bf00
   python -X utf8 -m c2worker install --config <config>
   Start-ScheduledTask "CyberDat C2 worker serve"
   ```

Entries enabled in "Story sources" that the old registry does not know are ignored. The file `told-sentences.jsonl` in the data
directory of the worker may stay: the old worker does not read it.

## Current staging gate (fix/c2-gate-current)

The patch recognises the reviewed current clause, including classic.drupal.org
and its exact SA-CORE/SA-CONTRIB paths and the MSRC CVRF restriction. It keeps
that clause literally inside the old branch of an OR. Registry entries and
investigation publishers can add only hosts outside that old set. Even a
publisher saved with a broad old-host prefix cannot widen the old permissions.
The new branch requires GET; the common path guards reject percent escapes,
backslashes and dot segments. Existing command, caller, tagging and HTTPS
guards remain outside the replacement and stay byte-identical. An unknown
base still stops with STAGING_SAFETY_BASE_DRIFT. No plugin files change.

Run `python tests/content-c2-gate-current.test.py` offline, or pass a private
copy of the current gate as its only argument. It executes PHP decisions
before/after, checks all old hosts, vendor and investigation paths, negative
paths and caller/command/tag/HTTPS restrictions. It also checks that the rest
of the file is unchanged and that PHP lint passes. The existing package
acceptance test invokes it as well. Never commit a private gate copy.

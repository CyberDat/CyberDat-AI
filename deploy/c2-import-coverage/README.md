# C2 import coverage: installation package

For Codex. The owner approved the address list in [SOURCE-DOMAINS-5.md](../../docs/content-agent-c2/SOURCE-DOMAINS-5.md) on
24 December 2026; the installation itself still needs the owner's word.
Prepared and tested locally only; nothing here was installed anywhere. Base release: `d699415`.

| File | Purpose |
|---|---|
| `package.py` | check, install and roll back the 34 changed files of the plugin `cyberdat-content` |
| `manifest.json` | SHA-256 of every plugin file before and after |
| `egress_patch.py` | write a patched copy of the staging network gate |
| `build_manifest.py` | rebuilds `manifest.json` (developer tool, `--check` in CI) |

No database migration, no new option, no change of the theme, Research or systemd units.

## Order

The order matters. A 2.5 job that is frozen by the new code can only be read by the new worker.

1. **Worker first.** Branch `fix/c2-import-coverage-worker`. It reads both the old and the new jobs. Restart `serve` outside the
   windows 06:30, 12:30 and 18:30.
2. Pause the auto-import in the admin page and wait until no import run is active.
3. **Plugin.** Take the files from an export with unchanged line ends:

   ```sh
   git -c core.autocrlf=false worktree add /path/to/export <release SHA>
   cd /path/to/export/deploy/c2-import-coverage
   python3 package.py check    --plugins /path/to/wp-content/plugins      # must say: base
   python3 package.py apply    --plugins /path/to/wp-content/plugins --backup /path/to/new-backup-dir
   ```

   `check` stops when any file differs from `d699415`. Do not force it; compare that file first. Reload PHP-FPM if OPcache
   does not check timestamps.
4. **Network gate.** The must-use plugin that blocks outgoing requests on staging has its own host list. In this repository
   that list holds nine hosts, so for example FortiGuard, which has been in the registry since /2, is blocked there. Without
   this step the new addresses stay blocked and the stories stay cards.

   ```sh
   python3 egress_patch.py check --file /path/to/current-gate.php
   python3 egress_patch.py write --file /path/to/current-gate.php --out /path/to/new-gate.php
   php -l /path/to/new-gate.php && diff /path/to/current-gate.php /path/to/new-gate.php
   ```

   Back up the current gate, then replace it. `STAGING_SAFETY_BASE_DRIFT` means the server has another version of the clause:
   merge the output of `egress_patch.py clause` by hand and have it reviewed. The gate still applies to the same three
   WP-CLI commands and tagged HTTPS GETs only. The addresses of CERTs and researchers are not added.
   The patch also opens `raw.githubusercontent.com/CVEProject/cvelistV5/main/cves/` for the records of the CVE Program.
5. **Sources.** The owner enables the approved entries in "Story sources", among them `cve-program`. New entries are off until
   then; without `cve-program` no vendor record is read.
6. Check with `wp cyberdat-content c2 auto assess --research=<id>` on CVE-2025-29927 (GitHub, HTML), CVE-2026-131524
   (Cisco, CSAF) and CVE-2026-138442 (ServiceNow, CVE record). All three should end with `FULL_FREEZE_PASS`. The command creates no job.
7. Open "C2 auto-import", "PC wake windows" and "Story sources". Resume the auto-import.

The first passes read the waiting KEV records again, because the identity and registry revisions changed. That is at most two
stories per pass and the daily limit still applies.

## Roll back

```sh
python3 package.py rollback --plugins /path/to/wp-content/plugins --backup /path/to/new-backup-dir
```

Pause the auto-import first and put the old gate back. Then look for unfinished 2.5 jobs whose snapshot names
`c2-source-domains/5` or `derivation_policy`: the old plugin cannot read them. Finish them before the rollback, or leave them closed and let the owner
decide. Jobs and versions are never deleted. The new worker also works with the old plugin and needs no rollback. Entries
enabled in "Story sources" that the old registry does not know are ignored.

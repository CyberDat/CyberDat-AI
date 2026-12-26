# Simple writer: installation package of the theme, the plugin and the worker

For Codex. Release `c2-simple-writer-20261226.12`, on top of the theme `4a5d8c0`, the plugin `2200898` and the worker `6591277`
(`c2-drafts-20261225.10`). It takes the place of `c2-article-page-20261226.11` and `theme-article-page-20261226`: those two are not
installed on their own. **The installation itself needs the owner's word.** Everything was prepared and tested locally; nothing
is installed anywhere.

What is new:

* The article page after the owner's mockup (theme 1.6.0), as in `.11`.
* The plugin also takes document 8, an article made for that page: every text has its own place. Old articles and drafts open as
  before.
* The worker has a second writer (`c2worker/writer.py`): one journalist, one editor, five checks, two prompts. **It is off.** In the
  comparison of 26.12 it made more serious errors than the old writer (21 against 11 in 85 articles), so the old one stays in use
  until the owner decides otherwise. Section "The new writer" says how to switch.

| Part | In the archive | Live now | After the installation |
|---|---|---|---|
| Theme `cyberdat` | `theme/` (its own package, unpacked) | `4a5d8c0` (1.5.0) | 1.6.0, `theme` in `RELEASE.json` |
| Plugin `cyberdat-content` | `wp-content/plugins/cyberdat-content/` (changed files only) | `2200898` | `plugin_commit` in `RELEASE.json` |
| Worker (owner's PC) | `worker/c2-worker.bundle` | `6591277` | `worker_commit` in `RELEASE.json` |

No database migration, no new option on the server, no change of the network gate, Research, units, main or production.
`egress_patch.py` and `INVESTIGATION-ADDRESSES.md` are the ones of `.10` and are not needed here.

| Script | Purpose |
|---|---|
| `theme/deploy/theme-article-page/theme_package.py` | check, install and roll back the theme files |
| `package.py` | check, install and roll back the plugin files |
| `verify.py` | check every part after the installation |
| `manifest.json` | SHA-256 of every plugin file before and after |
| `bundle.py`, `build_manifest.py` | developer tools that build this package |

## Before you start

- Not in the windows 06:30, 12:30 and 18:30, and not while a C2 job is claimed.
- Unpack the archive into a new directory. All commands below run in `deploy/c2-import-coverage` of that directory.
- `python3 verify.py package` must say `archive  complete`.

## Order: theme, plugin, worker

The theme first: the new page uses its styles and fonts. The plugin before the worker: the old plugin refuses an article with
cards (`INVALID_SCHEMA`), while the new plugin takes the articles of the old worker as they are.

### 1. Theme (server)

```sh
cd ../../theme/deploy/theme-article-page
python3 theme_package.py check --theme /path/to/wp-content/themes/cyberdat      # original and missing only
python3 theme_package.py apply --theme /path/to/wp-content/themes/cyberdat --backup /path/to/new-theme-backup
cd ../../../deploy/c2-import-coverage
```

### 2. Plugin (server)

```sh
python3 package.py check --plugins /path/to/wp-content/plugins      # must say: base
python3 package.py apply --plugins /path/to/wp-content/plugins --backup /path/to/new-backup-dir
python3 verify.py plugin --plugins /path/to/wp-content/plugins
```

`check` stops when any file differs from `2200898`. Do not force it: compare that file first. Reload PHP-FPM if OPcache does
not check timestamps. Write down the line `contract ...`.

### 3. Worker (owner's PC, PowerShell)

```powershell
cd "C:\Users\CyberDat\CyberDat Tools"
git status --short                      # must print nothing
git rev-parse HEAD                      # must start with 6591277
git fetch <archive>\worker\c2-worker.bundle refs/c2-package/worker
cd workers\content-c2
python -X utf8 -m c2worker serve-stop --config <config> --reason "update" --wait 600
git merge --ff-only FETCH_HEAD
python -X utf8 -m c2worker check --config <config>
python -X utf8 -m c2worker install --config <config>
Start-ScheduledTask "CyberDat C2 worker serve"
python <archive>\deploy\c2-import-coverage\verify.py worker --repo "C:\Users\CyberDat\CyberDat Tools" --sha <worker_commit>
```

The line `contract ...` must be the same as on the server.

## Check after the installation

1. Open an approved C2 article and an editor preview at 390 px and 1280 px: the red label, "In 30 seconds" with three lines, the
   version table, green checks, no empty frame. Articles written before this release have no cards: their paragraph stays.
2. Let the worker take **one** job. The draft has either three or four cards with a red last one, or the paragraph with "What the
   attacker gets", or the paragraph alone.
3. Nothing is published by itself.

## The new writer

Only after the owner's word, and only when the theme and the plugin of this package are installed: stop the worker, write
`"story_writer": "simple"` into its config file, start it again. Its drafts are document 8: `prompt_template_revision` is
`c2-journalist/1`, two calls, and a yellow box "For the editor, not shown to readers" when there is something to look at. The box
is gone as soon as the article is approved. Back: take the line out and restart. Drafts of both kinds stay readable.

## Roll back

In reverse order.

1. Worker, first of all, so that no new article meets the old plugin:

   ```powershell
   cd "C:\Users\CyberDat\CyberDat Tools\workers\content-c2"
   python -X utf8 -m c2worker serve-stop --config <config> --reason "rollback" --wait 600
   git reset --keep 6591277
   python -X utf8 -m c2worker install --config <config>
   Start-ScheduledTask "CyberDat C2 worker serve"
   ```

   Take `story_writer` out of the config file first: the worker `6591277` does not know it and does not start with it.
2. `python3 package.py rollback --plugins /path/to/wp-content/plugins --backup /path/to/new-backup-dir`, then reload PHP-FPM.
   `package.py check` says `base`. Drafts with cards stay in the queue; the old page shows the text of the cards as paragraphs.
   A draft of the new writer (document 8) is **not** readable with the old plugin: reject it or write it again before.
3. Theme: `python3 theme_package.py rollback --theme ... --backup /path/to/new-theme-backup`.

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

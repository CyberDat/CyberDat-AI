# Article page: installation package of the plugin and the worker

For Codex. Release `c2-article-page-20261226.11`, on top of the plugin `2200898` and the worker `6591277`
(`c2-drafts-20261225.10`). **The installation itself needs the owner's word.** Everything was prepared and tested locally; nothing
is installed anywhere. The theme has a package of its own (`theme-article-page-20261226.zip`).

What is new: the article page after the owner's mockup. "In 30 seconds", the steps of the attack as cards or one red box, the
versions in a table of their own, checks in "What to do", key facts beside the text. The worker asks the model one more small
question per article (the cards); the main prompt, the length and the fact checks are the same.

| Part | In the archive | Live now | After the installation |
|---|---|---|---|
| Plugin `cyberdat-content` | `wp-content/plugins/cyberdat-content/` (changed files only) | `2200898` | `plugin_commit` in `RELEASE.json` |
| Worker (owner's PC) | `worker/c2-worker.bundle` | `6591277` | `worker_commit` in `RELEASE.json` |

No database migration, no new option, no change of the network gate, Research, units, main or production. `egress_patch.py` and
`INVESTIGATION-ADDRESSES.md` are the ones of `.10` and are not needed here.

| Script | Purpose |
|---|---|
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

### 1. Theme

Its own package and README.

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
   attacker gets", or the paragraph alone. The last call of the provenance has the scope `/how_attack_works`.
3. Nothing is published by itself.

## Roll back

In reverse order.

1. Worker, first of all, so that no article with cards meets the old plugin:

   ```powershell
   cd "C:\Users\CyberDat\CyberDat Tools\workers\content-c2"
   python -X utf8 -m c2worker serve-stop --config <config> --reason "rollback" --wait 600
   git reset --keep 6591277
   python -X utf8 -m c2worker install --config <config>
   Start-ScheduledTask "CyberDat C2 worker serve"
   ```

2. `python3 package.py rollback --plugins /path/to/wp-content/plugins --backup /path/to/new-backup-dir`, then reload PHP-FPM.
   `package.py check` says `base`. Drafts with cards stay in the queue; the old page shows the text of the cards as paragraphs.
3. Theme, with its own package.

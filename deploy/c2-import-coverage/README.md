# The new writer in the style for juniors: installation package of the theme, the plugin and the worker

For Codex. Release `c2-writer-style-20261226.15`, on top of the theme `4a5d8c0`, the plugin `0ef52b5` (branch
`fix/c2-gate-current`, as it stands on staging) and the worker `6591277`. It takes the place of `.14`, `.13`, `.12`, `.11` and
`theme-article-page-20261226`: none of those is installed. **The installation itself needs the owner's word.** Everything was
prepared and tested locally; nothing is installed anywhere.

Against `.14` only the worker changed. The theme and the plugin are the same commits, so the scripts still call the plugin part
`c2-writer-style-20261226.14`, and the contract is the same (`c786e05d676d0e0f`). **The owner chooses between `.15` and `.14`**: the
only difference is the worker commit, `b1d5316c687885719cda17c87fb275d2ed047d74` for `.15` and `246d0539b4e37cf960ee93423bb5be187f0f28a5` for `.14`.

What is new:

* The article page after the owner's mockup (theme 1.6.0).
* The plugin takes document 8, an article made for that page: every text has its own place. Old articles and drafts open as before,
  and drafts of the old worker are still taken, so that theme, plugin and worker can be installed one after the other.
* The worker writes every article with the new writer (`c2worker/writer.py`), for juniors and students of IT security: the real term
  for every technique, rare ones explained once in brackets, no invented people, only the advice of the source. The old writer is
  gone from the code, with its rules. Results: `docs/content-agent-c2/WRITER-STYLE-20261226.md`.
* The way from the claim to the draft goes on by itself after a fault: Ollama gone, the VPS answering 503, a lost network, sleep,
  a restart of the PC. README of the worker, "After a fault the work goes on".

| Part | Where it is on GitHub | Live now | After the installation |
|---|---|---|---|
| Theme `cyberdat` | branch `feat/article-page-theme`, commit `6011d9d0c8ba9609a397ef06054102f4eeb2668b` | `4a5d8c0` (1.5.0) | 1.6.0 |
| Plugin `cyberdat-content` | branch `feat/writer-style`, commit `a0799a89b8198d860765c11755b596fc9bdd6d19`; later commits there are documents | `0ef52b5` | that commit |
| Worker (owner's PC) | branch `feat/writer-style-worker`, the commit of the version the owner chose (`<worker commit>` below) | `6591277` | that commit |

No database migration, no new option on the server, no change of the network gate, Research, units, main or production.
`egress_patch.py` and `INVESTIGATION-ADDRESSES.md` are the ones of `0ef52b5` and are not needed here.

| Script | Purpose |
|---|---|
| `deploy/theme-article-page/theme_package.py` (theme commit) | check, install and roll back the theme files |
| `package.py` | check, install and roll back the plugin files |
| `verify.py` | check every part after the installation |
| `manifest.json` | SHA-256 of every plugin file before and after |
| `bundle.py`, `build_manifest.py` | developer tools: the spare archive, the manifest |

## Before you start

- Not in the windows 06:30, 12:30 and 18:30, and not while a C2 job is claimed.
- Take the theme and the plugin straight from GitHub, each by its commit, into a new directory on the server. No archive is needed;
  git compares every file with the commit.

```sh
get() { git init -q "$1" && git -C "$1" fetch -q --depth 1 https://github.com/CyberDat/CyberDat-AI.git "$2" \
        && git -C "$1" -c core.autocrlf=false checkout -q FETCH_HEAD && git -C "$1" rev-parse HEAD; }
get c2-theme  6011d9d0c8ba9609a397ef06054102f4eeb2668b      # prints the same commit
get c2-plugin a0799a89b8198d860765c11755b596fc9bdd6d19      # prints the same commit
```

- Without GitHub the spare archive `c2-writer-style-20261226.15.zip` holds the same files (`theme/`, the changed plugin files, the worker
  as a git bundle). There `python3 verify.py package` must say `archive  complete`.

## Order: theme, plugin, worker

The theme first: the new page uses its styles and fonts. The plugin before the worker: the old plugin refuses the page document
of the new worker (`INVALID_SCHEMA`), while the new plugin takes the articles of the old worker as they are.

### 1. Theme (server)

```sh
cd c2-theme/deploy/theme-article-page          # in the archive: theme/deploy/theme-article-page
python3 theme_package.py check --theme /path/to/wp-content/themes/cyberdat      # original and missing only
python3 theme_package.py apply --theme /path/to/wp-content/themes/cyberdat --backup /path/to/new-theme-backup
```

### 2. Plugin (server)

```sh
cd c2-plugin/deploy/c2-import-coverage         # in the archive: deploy/c2-import-coverage
python3 verify.py package                                           # must say: checkout  a0799a89b8198d860765c11755b596fc9bdd6d19
python3 package.py check --plugins /path/to/wp-content/plugins      # must say: base
python3 package.py apply --plugins /path/to/wp-content/plugins --backup /path/to/new-backup-dir
python3 verify.py plugin --plugins /path/to/wp-content/plugins
```

`check` stops when any file differs from `0ef52b5`. Do not force it: compare that file first. Reload PHP-FPM if OPcache does
not check timestamps. Write down the line `contract ...`.

### 3. Worker (owner's PC, PowerShell)

```powershell
cd "C:\Users\CyberDat\CyberDat Tools"
git status --short                      # must print nothing
git rev-parse HEAD                      # must start with 6591277
git fetch origin <worker commit>        # or: git fetch <archive>\worker\c2-worker.bundle refs/c2-package/worker
cd workers\content-c2
python -X utf8 -m c2worker serve-stop --config <config> --reason "update" --wait 600
git merge --ff-only FETCH_HEAD
python -X utf8 -m c2worker check --config <config>
python -X utf8 -m c2worker install --config <config>
Start-ScheduledTask "CyberDat C2 worker serve"
python <c2-plugin or archive>\deploy\c2-import-coverage\verify.py worker --repo "C:\Users\CyberDat\CyberDat Tools" --sha <worker commit>
```

The line `contract ...` must be the same as on the server.

## Check after the installation

1. Open an approved C2 article and an editor preview at 390 px and 1280 px: the red label, "In 30 seconds" with three lines, the
   version table, green checks, no empty frame. Articles written before this release have no cards: their paragraph stays.
2. Let the worker take **one** job. The draft is document 8: `prompt_template_revision` is `c2-pages/2`, and the review page shows a
   yellow box "For the editor, not shown to readers" when there is something to look at. The box is gone as soon as the article
   is approved.
3. Nothing is published by itself.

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

   The config file needs no change in either direction. The new worker still accepts the keys `story_writer` and
   `story_scenario` and ignores them; the worker `6591277` does not know `story_writer`: do not add it.
2. `python3 package.py rollback --plugins /path/to/wp-content/plugins --backup /path/to/new-backup-dir`, then reload PHP-FPM.
   `package.py check` says `base`. A draft of the new writer (document 8) is **not** readable with the old plugin: reject it or have it
   written again before.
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

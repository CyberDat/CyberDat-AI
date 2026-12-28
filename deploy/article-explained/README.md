# The explanation in front of the cards, and marks the owner can act on: installation package of the plugin

For Codex. Package `article-explained-20261228.1`, on top of the plugin `41a3a371bc1601279b7b44572fe2dec5356aae14` ("Написать заново").
**The installation needs the owner's word.** Everything was tested locally; nothing is installed anywhere.

Only files of the plugin `cyberdat-content` change. No table, no migration, no option, no change of the network gate, of timers and
units, of the theme, `main` or production.

What is new:

* **Contract.** A document `/8` may carry `explanation`: 0 to 4 paragraphs in front of the cards of "How the attack works", together
  with `steps`. It is optional. A document without it is valid and looks as before; one without cards still needs `attack` as before.
  New codes of marks: `UNCONFIRMED`, `SOURCES_DIFFER`, `NO_BULLETIN`, `TABLE_GAP`, `TABLE_GUESSED`, `DOUBT`. The old codes stay.
  Hash of the contract before: `c786e05d676d0e0f`, after: `70e39a72eb7abb68`.
* **Page.** The paragraphs stand in the same section above the cards. The owner edits them like every other text.
* **Marks.** "Проверьте перед публикацией" shows only what a person has to decide, in Russian, each with what to do, the links to the
  sources and a jump to the place in the article. Everything else is folded under "Технические подробности". Nothing to decide: a green
  line "Замечаний нет". Drafts written before are read the same way; their stored marks are not changed.

## Order: this package first, then the worker

The new plugin accepts both kinds of documents, so nothing stops in between. The other way round the old plugin would refuse every
article of the new worker (`explanation` is an unknown field there).

1. This package on the server.
2. The worker `feat/article-explained-worker` on the owner's PC (Claude Code does that, on the owner's word).

## Before you start

- Not in the windows 06:15–07:00, 12:15–13:00 and 18:15–19:00, and not while a C2 job is claimed.
- The base is the package `queue-rewrite-20261228.1`. If staging still has the plugin before it, install that one first.
- Take the package from GitHub by its commit, into a new directory on the server:

```sh
git init -q article-explained && cd article-explained
git fetch -q --depth 1 https://github.com/CyberDat/CyberDat-AI.git <commit> && git -c core.autocrlf=false checkout -q FETCH_HEAD
git rev-parse HEAD      # prints the same commit
```

## Install

```sh
python3 deploy/article-explained/package.py check --plugins /path/to/wp-content/plugins      # must say: base
python3 deploy/article-explained/package.py apply --plugins /path/to/wp-content/plugins --backup /path/to/new-backup-dir
python3 deploy/article-explained/package.py check --plugins /path/to/wp-content/plugins      # must say: installed
```

`check` stops when any file of the plugin differs from the base. Do not force it: compare that file first. A failure in the middle
puts the old files back by itself. Reload PHP-FPM if OPcache does not check timestamps.

Then look, without pressing anything: an article written before looks as before in its preview, and above it stands either the yellow
box with a few Russian lines or the green line.

## Roll back

**The worker goes back first** (to `c6b9ddb`, or to the version that ran before), then the plugin:

```sh
python3 deploy/article-explained/package.py rollback --plugins /path/to/wp-content/plugins --backup /path/to/that-backup-dir
```

The data stay. A draft that already has `explanation` is not valid for the older plugin: it is not lost, but cannot be approved there.
Write it again after the rollback, or put this package back.

## For developers

`schemas/content-agent-c2/v2.5/` holds the contract, `includes/page-marks.php` the words of the marks, `includes/page-render.php` the page.
`manifest.json` holds the SHA-256 of every plugin file before and after; `build_manifest.py` writes it from git, `--check` compares. The
file work is done by `deploy/c2-import-coverage/package.py`.

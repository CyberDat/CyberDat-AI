# Bulletins of the vendors, read whole: installation package of the plugin

For Codex. Package `vendor-bulletins-20261229.1`, on top of the package `fresh-topics-20261229.1` (commit `8d8b3dcb4187ce84da2fe700f9f2d9fd1329f9d1`).
**The installation needs the owner's word.** Everything was tested locally; nothing is installed anywhere.

Only files of the plugin `cyberdat-content` change. No table, no migration, no option, no network gate, no new site, no timer or unit, no
theme, nothing of `main` or production. The contract with the worker stays `70e39a72eb7abb68`; the worker is not touched.

What is new:

* **Whole lists of releases.** A bulletin about several CVEs often keeps "Affected versions" and "Solution" in sections that name no CVE.
  They are taken whole when no line of a CVE names a release of its own, with the heading of the columns. When a long page meets the
  text limit, the sections with versions and fixes are kept first. Two lines in one cell are no longer glued together.
* **Machine-readable copy, then the page.** For an advisory with an official CSAF or JSON copy the copy is asked first and the page of the
  same advisory after it when the copy gives nothing. The product tree of a CSAF document gives a table only where neither the
  bulletin nor the CVE record of the vendor has one.
* **Why a bulletin is missing.** The import journal gets one line per collection, `BULLETIN_SOURCES`: every address, what came of it. The queue
  shows the reason in Russian and the link beside "Бюллетень производителя не получен"; the mark is also set by the server
  when the material holds no bulletin and the worker did not say so. Readers never see it.

The checks of HTTPS, robots.txt, redirects, prompt injection and the name of the client are as before, and so is the list of approved sites.
Frozen inputs, stored versions, published pages and covers keep every byte.

## Install

`fresh-topics` must be installed. Not in the windows 06:15–07:00, 12:15–13:00 and 18:15–19:00, and not while a C2 job is claimed.

```sh
git init -q vendor-bulletins && cd vendor-bulletins
git fetch -q --depth 1 https://github.com/CyberDat/CyberDat-AI.git <commit> && git -c core.autocrlf=false checkout -q FETCH_HEAD
git rev-parse HEAD      # prints the same commit
python3 deploy/vendor-bulletins/package.py check --plugins /path/to/wp-content/plugins      # must say: base
python3 deploy/vendor-bulletins/package.py apply --plugins /path/to/wp-content/plugins --backup /path/to/new-backup-dir
python3 deploy/vendor-bulletins/package.py check --plugins /path/to/wp-content/plugins      # must say: installed
```

`check` stops when any file of the plugin differs from the base. Do not force it: compare that file first. A failure in the middle
puts the old files back by itself. Reload PHP-FPM if OPcache does not check timestamps.

## Roll back

```sh
python3 deploy/vendor-bulletins/package.py rollback --plugins /path/to/wp-content/plugins --backup /path/to/that-backup-dir
```

The plugin is then `fresh-topics` again. The data stay: the older plugin shows the `BULLETIN_SOURCES` lines of the journal by their code.

## For developers

`tests/content-c2-vendor-bulletins.test.php` holds the rules of reading, the order of the addresses and the reasons. `manifest.json` holds the
SHA-256 of every plugin file before and after; `build_manifest.py` writes it from git, `--check` compares. The file work is done by
`deploy/c2-import-coverage/package.py`.

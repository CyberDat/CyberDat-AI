# Fresh topics, whole vendor bulletins, plain covers: one installation package of the plugin

For Codex. Package `fresh-and-bulletins-20261229.2`, on top of the installed release `75a5d5709560bacc87539c0851c2c12286e0b0ca`
(article-explained). It replaces the two packages `fresh-topics-20261229.1` and `vendor-bulletins-20261229.1` of the commits before it.
**The installation needs the owner's word.** Everything was tested locally; nothing is installed anywhere.

Only files of the plugin `cyberdat-content` change. No table, no migration, no timer or unit, no theme, nothing of `main` or production.
The contract with the worker stays `70e39a72eb7abb68`; the worker is not touched. Two steps are outside the package: the staging network gate
gets the addresses of the new sites, and the owner's list "Story sources" gets their names. Without both the new sites stay unread.

What is new:

* **Fresh topics.** The automatic import takes a topic only when its news is not older than `candidate_age_days` (7) of
  `resources/c2/auto-import/policy.json`; the journal says `TOPIC_TOO_OLD` or `TOPIC_NO_DATE`.
* **Whole lists of releases.** Sections "Affected versions", "Solution" or "Released versions" of a bulletin about several CVEs are taken whole
  when no line of a CVE names a release of its own. The advice for a product line at its end of life is not a fix and stays out.
* **Machine-readable copy, then the page**, and a line `BULLETIN_SOURCES` in the import journal that says why a bulletin is missing.
* **Nine more sites and one more path**, approved by the owner on 29 December 2026: `docs/content-agent-c2/SOURCE-DOMAINS-5.md`.
* **The line on the cover** is an ordinary sentence after the name of the product: "Argo CD: unauthorized information disclosure".
  Acronyms and names keep their letters.
* **Covers are plain.** Automatic is always the simple panel. A cover that exists keeps its picture, its line and its approval.

The checks of HTTPS, robots.txt, redirects, prompt injection and the name of the client are as before.
Frozen inputs, stored versions, published pages and covers keep every byte.

## Install

Not in the windows 06:15–07:00, 12:15–13:00 and 18:15–19:00, and not while a C2 job is claimed.

```sh
git init -q fresh-and-bulletins && cd fresh-and-bulletins
git fetch -q --depth 1 https://github.com/CyberDat/CyberDat-AI.git <commit> && git -c core.autocrlf=false checkout -q FETCH_HEAD
git rev-parse HEAD      # prints the same commit
python3 deploy/fresh-and-bulletins/package.py check --plugins /path/to/wp-content/plugins      # must say: base
python3 deploy/fresh-and-bulletins/package.py apply --plugins /path/to/wp-content/plugins --backup /path/to/new-backup-dir
python3 deploy/fresh-and-bulletins/package.py check --plugins /path/to/wp-content/plugins      # must say: installed
python3 deploy/c2-import-coverage/egress_patch.py check --file GATE.php                        # names the new addresses
python3 deploy/c2-import-coverage/egress_patch.py write --file GATE.php --out GATE.new.php     # then lint and put it in place
```

`check` stops when any file of the plugin differs from the base. Do not force it: compare that file first. A failure in the middle
puts the old files back by itself. Reload PHP-FPM if OPcache does not check timestamps. `egress_patch.py` changes only the list of vendor
addresses inside its own clause and stops when the text around it is unknown or an address of the old list would be lost.

Then switch on the new names in the admin menu "Story sources": `apache-struts`, `apache-tomcat`, `monai-label`, `movabletype`, `php-src`,
`strapi`, `unrealircd`, `zammad`, `zammad-github`.

## Roll back

First take the nine names off in "Story sources" (the older plugin refuses to save a list with names it does not know), put the old gate
file back, then:

```sh
python3 deploy/fresh-and-bulletins/package.py rollback --plugins /path/to/wp-content/plugins --backup /path/to/that-backup-dir
```

The plugin is then article-explained again. The data stay: the older plugin shows the new lines of the journal by their code.

## For developers

`manifest.json` holds the SHA-256 of every plugin file before and after; `build_manifest.py` writes it from git, `--check` compares. The file
work is done by `deploy/c2-import-coverage/package.py`.

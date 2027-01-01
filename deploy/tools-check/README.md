# Corrections of the tools — one installation package

For Codex. Staging only, and **the installation needs the owner's word**. 29 files of the theme `cyberdat`, which becomes `Version: 1.11.2`. No file is new, none is
removed. The plugin, the database, the worker on the PC, the Telegram service and nginx stay as they are. It installs on 43cc3da5cfd1649f15fa77c3369e504442e3f471, that is after
`clean-telegram`. Anything else is reported as `CHANGED` and nothing is written.

## What is corrected

| Tool | Before | Now | Rules |
|---|---|---|---|
| Agent Leak Inspector | "more than 150,000 words" under every leak check | only above the limit | 2027-01-01.1 |
| Log Anonymizer | `ERROR`, `WARN` … hidden as a computer; passwords in commands left open | levels stay; passwords of curl, mysql, sshpass, docker login, psexec, net user, net use and any `--password` are hidden | 2027-01-01.1 |
| YARA/Sigma Validator | links, hashes, paths reported as secrets; new ATT&CK tactics unknown; an unused YARA string only a warning | they are not; ATT&CK 20.2 and the tags of the Sigma specification; an error, as for the compiler | 2027-01-01.1 |
| ATLAS Mapper | data of 2026.10 | data of 2026.12, renumbered techniques, hidden instructions in a page, an email or a document | 2027-01-01.1 |
| Email Header Analyzer, Container Hardening Audit | the file button of the browser, in its language; headings stuck to the text above | the button of the site with the name of the file beside it; normal distance | 2027-01-01.1 |
| Container Hardening Audit | a masked password in a URL masked again and again | once | 2027-01-01.1 |
| CVSS Calculator | the old status under an error | cleared | none |
| all | "1 tools", "1 errors" | singular | |

LOTL Analyzer and MCP Checker have new rule dates because a text of their engines changed (singular). The engine of the Prompt Injection Detector is not touched: the plugin has a copy of it.

## Data of ATLAS

| | |
|---|---|
| Data | MITRE ATLAS, release 2026.12 (2026-12-23) |
| Source | github.com/mitre-atlas/atlas-data, commit `779ecb9dfec0bf7f1642e64d6e68196a326c69c8`, file `dist/v6/ATLAS-2026.12.yaml` |
| License | Apache License 2.0, Copyright 2021-2026 MITRE; `LICENSE-ATLAS.txt` and `LICENSE-APACHE-2.0.txt` beside the data, compared with the new release: unchanged |
| Made by | `deploy/tools-atlas-mapper/update-atlas-data.cjs`, which pins the sums of the source |

## Install

```sh
git init -q tools-check && cd tools-check
git fetch -q --depth 1 https://github.com/CyberDat/CyberDat-AI.git <commit> && git -c core.autocrlf=false checkout -q FETCH_HEAD
git rev-parse HEAD                                                      # prints the same commit
python3 deploy/tools-check/package.py check --site SITE                  # 29 known, no CHANGED
python3 deploy/tools-check/package.py apply --site SITE --backup NEW_DIR # NEW_DIR must not exist yet
python3 deploy/tools-check/package.py check --site SITE                  # 29 installed
```

Reload PHP-FPM if OPcache does not check timestamps. Nothing else to restart.

## Check

* the version of the theme, in the file itself: `grep '^Version:' SITE/wp-content/themes/cyberdat/style.css` prints `Version: 1.11.2`. Do not look for the number in the address
  of a style: the theme writes the time the file was changed there;
* `/tools/log-anonymizer/`: `2026-12-31 10:00:03 ERROR main: failed` stays as it is; in `curl -u admin:Example-Pass-1 https://example.com/` the password becomes `SECRET_1`;
* `/tools/mitre-atlas-mapper/`: the source below says release 2026.12;
* `/tools/email-header-analyzer/` and `/tools/container-hardening-audit/`: the buttons "Open a saved message" and "Open files";
* the headers of these pages, `Content-Security-Policy` first, are the same as before.

## Take it back

```sh
python3 deploy/tools-check/package.py rollback --site SITE --backup NEW_DIR
```

Then reload PHP-FPM. Every file is what it was, byte for byte.

## For developers

`manifest.json` comes from git: `build.py`, and `build.py --check` in the tests. `tests/tools-check-package.test.py` installs and rolls back on a copy;
`tests/tools-check.test.cjs` has one check for the cause of each mistake. The rules of SigmaHQ and signature-base used for the measurement are not in the repository.

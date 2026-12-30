# News page, CVSS Calculator, search words of the 11 older tools — one installation package

For Codex. Staging only, and **the installation needs the owner's word**. This package replaces `deploy/cvss-calculator`. It installs on
one of two states and finds out by itself which one it is:

* A: the state after `ai-news-full` (49da31a758a6c4af5c8c48ecbf3d91f7a9625254). Install that package first, from its own commit.
* B: the same with the CVSS Calculator (b6209c8fea9502fb747d26544843ed514fc0433e) already installed.

Anything else is reported as `CHANGED` and nothing is written.

## What is new

News:

* The big story stands in a frame as wide as the page, the live wire beside it. No slow zoom, and no picture larger than its file.
* At most four stories at the top, fewer while the list below would have less than three. The pulse shows exactly those.
* "Latest stories" with up to eight cards stands right below the pulse, then "Choose your topic" and "Older stories"; twelve cards on
  the later pages. The same for Cybersecurity, its filters and AI. The addresses of older pages keep working.
* One line on the front page: "Free security tools that run in your browser".

Tools:

* `/tools/cvss-calculator/`, the twelfth tool: versions 3.1 and 4.0, scored in the browser by the official code of FIRST and Red Hat.
* The page alone gets `connect-src 'self'`: it may ask `GET /wp-json/cyberdat/v1/cvss?cve=CVE-…` for the published scores of one CVE. The
  other 11 tool pages keep `connect-src 'none'`.
* The server answers from its own CVE index. If the number is not there, it reads the record of the CVE Program and of NVD, two fixed
  addresses, one lookup at a time: at most 10 a minute, 600 a day and 15 per visitor in ten minutes. Answers are kept for a day.
  It works without the plugins too, so also on production.
* A CVSS score in an article, in the KEV table, in the feed of Threat Intelligence and in the window with source records is a link to the
  calculator when its vector is known. Stored texts do not change; the link is made when the page is shown.
* Search titles, descriptions and a few lines of text for the 11 older tools. Names, addresses and tools stay as they are.
* Tools: Email Header Analyzer first, the others in their order, CVSS Calculator last.

`cyberdat-content`, `cyberdat-ai-news`, the C2 contract and the worker are not touched. No new table, no new timer.

## Install

Not in the windows 06:15–07:00, 12:15–13:00 and 18:15–19:00 Europe/Berlin.

```sh
git init -q calculator-and-news && cd calculator-and-news
git fetch -q --depth 1 https://github.com/CyberDat/CyberDat-AI.git <commit> && git -c core.autocrlf=false checkout -q FETCH_HEAD
git rev-parse HEAD                                                                    # prints the same commit
python3 deploy/calculator-and-news/package.py check --site SITE                           # known and missing, no CHANGED
python3 deploy/calculator-and-news/package.py apply --site SITE --backup NEW_DIR          # NEW_DIR must not exist yet
python3 deploy/calculator-and-news/package.py check --site SITE                           # 37 installed
```

In state A the first check says `known` and `missing`, in state B `installed`, `known`.

Then, in this order. **State B: steps 2 and 3 are done already, skip them** (`gate_patch.py check` says so, and `pages.php check` shows
the calculator page as published):

1. Reload PHP-FPM if OPcache does not check timestamps. Clear the page cache, if there is one, for `/`, `/news/` and everything below it.
2. The network gate: `gate_patch.py check --file GATE.php`, `gate_patch.py write --file GATE.php --out GATE.new.php`, lint, compare, put it
   in place. It lets only the tagged CVE search read exactly the two official records of one CVE number. The order with the gate patch of
   `ai-news-full` does not matter. If the gate decides more after `$c2allowed`, check that these web requests really pass (step 5).
3. The page and the search titles. Send the output of `check` to the owner: it is the table "was / becomes" with the live old values.

   ```sh
   wp --user=ADMIN eval-file deploy/calculator-and-news/pages.php check
   wp --user=ADMIN eval-file deploy/calculator-and-news/pages.php apply /PRIVATE/cvss-old-values.json    # a file that does not exist yet
   ```

   It stores the old Rank Math values, changes them, and publishes the new page; its robots setting is the one of the Email Header Analyzer.
4. Look at it: `/news/` shows the big story in a frame, the live wire beside it, the pulse, then "Latest stories". With four published
   stories one is at the top and three are cards. `/news/cybersecurity/`, `/news/ai/` and `/news/page/2/` open or lead to a page that does. The
   front page says "Free security tools that run in your browser".
5. `/tools/` shows 12 cards, the first is Email Header Analyzer, the last CVSS Calculator. On the calculator search for
   `CVE-2021-44228`: at least one score of 10.0. If the page says that the official records did not answer, the gate still blocks them.
   `curl -sI` of the calculator shows `connect-src 'self'`, of any other tool `connect-src 'none'`.

## Roll back

State A: first the page and the titles, then the gate, then the files. State B: only the last command; it gives back the calculator
as it was before, and its page, titles and gate stay.

```sh
wp --user=ADMIN eval-file deploy/calculator-and-news/pages.php rollback /PRIVATE/cvss-old-values.json
# put the old gate back
python3 deploy/calculator-and-news/package.py rollback --site SITE --backup NEW_DIR
```

The titles, descriptions and files are then what they were, byte for byte, and in state A the new page is gone. Left over are the option
`cyberdat_cvss_quota` and transients `cyberdat_cvss_*` that expire by themselves: `wp option delete cyberdat_cvss_quota`.

## Code of others

| File | From | License |
| --- | --- | --- |
| `assets/js/cvss-calculator/cvss40.js` | RedHatProductSecurity/cvss-v4-calculator, commit b0930b7646be5892492df16ba81cd8d8423eb49a, unmodified | BSD 2-Clause, text beside it |
| `assets/js/cvss-calculator/cvsscalc31.js` | FIRST, calculator of CVSS 3.1, unmodified | BSD 3-Clause, text in the file |

CVSS is owned by FIRST.Org, Inc. and used by permission; the page says so. A test compares the checksums of these files.

## For developers

`manifest.json` comes from git: `build.py`, and `build.py --check` in the tests. `tests/cvss-calculator-site.test.cjs` runs the PHP and
Python tests, `tests/cvss-calculator-engine.test.cjs` the official examples of FIRST, `tests/cvss-calculator-browser.test.cjs` the page on the
local stand, `tests/news-list-browser.test.cjs` the News page there.

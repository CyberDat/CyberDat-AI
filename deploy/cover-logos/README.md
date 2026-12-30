# Logos in colour on covers, yellow product in the Content Queue — one installation package

For Codex. Staging only, and **the installation needs the owner's word**. It changes the plugin `cyberdat-content` and nothing else.
It installs on 9e72a3fd979c7d691e8bc378cc115ba8b4c18341, the state on staging after `calculator-and-news`. Anything else is reported as `CHANGED` and nothing is written.

## What is new

* 149 logos in colour lie in the plugin, made from two pinned packages (LobeHub icons, MIT; Iconify logos, CC0), with source, license and
  checksum. The Simple Icons on the server are drawn in the colour of the brand, or in white where that cannot be seen on a cover.
* Left out by the owner: Microsoft and its products, Adobe with Magento, Oracle with Java and MySQL, OpenAI with ChatGPT, xAI with Grok. No set
  proposes them, and a cover shows the name only, even if such a logo was approved before.
* AI News covers have a logo too: that of the product, else of the company.
* A vendor stored under another name ("Fortinet, Inc.") is found.
* A long name that does not fit beside the logo gives a cover without the logo; no article is stopped by it.
* The product in a headline of the Content Queue is yellow, by the same rule as on the site.
* Covers of approved and published articles stay as they are.

The check of SVG files, the C2 contract, the worker, the network gate and the timers did not change. No new table, no new address.

## Install

Not in the windows 06:15–07:00, 12:15–13:00 and 18:15–19:00 Europe/Berlin and not while a C2 job is claimed.

```sh
git init -q cover-logos && cd cover-logos
git fetch -q --depth 1 https://github.com/CyberDat/CyberDat-AI.git <commit> && git -c core.autocrlf=false checkout -q FETCH_HEAD
git rev-parse HEAD                                                       # prints the same commit
python3 deploy/cover-logos/package.py check --site SITE                  # known and missing, no CHANGED
wp option get cdca_cover_vendors_v1 --format=json > /PRIVATE/vendors-before.json                   # a file that does not exist yet
python3 deploy/cover-logos/package.py apply --site SITE --backup NEW_DIR # NEW_DIR must not exist yet
python3 deploy/cover-logos/package.py check --site SITE                  # 164 installed
```

Then:

1. Reload PHP-FPM if OPcache does not check timestamps.
2. `wp --user=ADMIN cyberdat-content vendor-logos colors` proposes the logos and prints what it did. `from_vendor_site` were not touched,
   `left_out_by_owner` are the brands without a logo by decision. If
   `failed` is not empty, send it to the owner.
3. `wp --user=ADMIN cyberdat-content vendor-logos dark` prints the approved logos from vendors' own sites that can hardly be seen on a dark
   cover. **Send this list to the owner.** Change nothing.
4. **Approve nothing.** The owner opens Vendor logos, looks at the candidates and approves them there. Until then covers stay as they are.
5. Look at it: Vendor logos shows the candidates in colour on a dark ground; a headline in the Content Queue has its product in yellow.

After the approval the covers of drafts are made anew and wait for the editor, #487 (Fortinet) among them if it is still a draft.

## Roll back

The older plugin does not know the new logos, so the list of vendors goes back with the files:

```sh
python3 deploy/cover-logos/package.py rollback --site SITE --backup NEW_DIR
wp option update cdca_cover_vendors_v1 --format=json < /PRIVATE/vendors-before.json
```

Vendors registered and logos approved since the installation are lost with that. The files are what they were, byte for byte. A draft whose
cover was made with a new logo says "rebuild required"; "Rebuild" in the Content Queue makes it with the old one. An article approved with
a new logo in between must be sent back to review first: the older plugin does not publish it otherwise.

## For developers

`tools/brand-logos/brands.txt` is the list of brands, `tools/brand-logos/build.py fetch|build|check` makes the pictures.
`manifest.json` comes from git: `build.py`, and `build.py --check` in the tests. `tests/cover-logos-package.test.py` installs and rolls back on
a copy, `tests/content-c2-brand-logos.test.php` checks colours, names, layout and headline, `tests/content-c2-cover-wp.test.php` the
approval in WordPress.

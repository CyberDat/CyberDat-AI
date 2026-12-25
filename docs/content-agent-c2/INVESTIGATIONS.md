# Investigations: the second stream of articles

Owner task of 25 December 2026, `c2-investigation/1`. **Prepared, not installed. The import is off until the owner switches it on.**

A publisher of the owner's list describes an attack it investigated itself. Such an article has no CVE, no KEV entry and no table
of versions, and one source is enough for it. Every other topic keeps the two independent organisations of `c2-auto-import/1`:
the rules and the thresholds of the vulnerability import are unchanged. A draft always waits for a person.

## Where the rules are

| File | Holds |
|---|---|
| `schemas/content-agent-c2/v2.5/investigation-policy.json` | default publishers, selection of posts, limits, every pattern of the checks |
| `schemas/content-agent-c2/v2.5/investigation.schema.json` | brief, snapshot, document 7, provenance |
| `schemas/content-agent-c2/v2.5/investigation_reference.py` | the reference of the checks (the worker uses it as it is) |
| `includes/c2/investigation-source.php` | feed, selection, text of the page (pure functions) |
| `includes/c2/investigation.php` | the same checks in PHP |
| `includes/c2/investigation-import.php`, `investigation-admin.php` | list, switch, pass, freeze, owner's page |

`tests/content-c2-investigation-differential.py` compares PHP with the reference, `tests/content-c2-investigation.test.php` goes
from the feed to the draft and the page. All fixtures are synthetic.

## The list

Admin page "C2 investigations": name, feed address, the address articles begin with, other names, products. Defaults: Microsoft,
Cisco Talos, Unit 42, Google Threat Intelligence, CrowdStrike. The owner adds, changes and removes rows; every change is recorded.
Only public HTTPS addresses without a query are accepted. The list is the WordPress option `cdca_c2_investigation_publishers`;
until it is saved the five defaults apply. The network gate of staging reads the same option, so a new publisher needs no new
patch. A publisher that is taken off the list closes its waiting jobs as well.

## Which posts

The pass runs inside the existing command `c2 auto tick`, after the vulnerability import and independent of its switch: at most two
publishers and two pages per pass, a feed at most every three hours, five seconds between two requests, robots.txt, HTTPS and
public addresses as in the vendor transport. No new timer.

A post is taken when all of this holds; the first reason against it is written into the audit:

* published in the last 45 days, under the article address of its publisher;
* the title is no advertisement, award, round-up, newsletter, guide, trend report, naming note and no advisory about a flaw;
* at least 35 sentences, at least three of them say what the publisher itself observed, found or investigated;
* an attack on somebody: attackers and victims in several sentences; no laboratory research;
* no CVE in the title or the first paragraphs or three times in the text (`VULNERABILITY_TOPIC`): that is the other stream;
* a date of the last months stands in a sentence about the attack;
* not told yet: another report with the same names (`DUPLICATE_INVESTIGATION`) or an article about a flaw this report names at
  least twice (`DUPLICATE_VULNERABILITY_ARTICLE`).

`wp cyberdat-content c2 auto assess --investigations` reads the feeds and shows the decisions while the switch is off. It creates
nothing.

## Which facts

The job holds the text of the report in blocks. The worker reads it in parts of about 700 words. The model names only the numbers
of the sentences that answer who, whom, how they got in, what they did, how it was noticed, what is not known, what to do. Code
copies the sentences. A list entry comes with the line that opens the list; a sentence that points back comes with the one before;
a number comes with the sentence that takes it back. Sentences of advice are never deeds of the attackers. Then the model chooses
once from what was found, and code adds what is missing for 450 words. The dates are asked for separately: this attack, another
one, or a publication.

`document.facts` lists them with block, start and end. The server compares each one with the frozen block.

## The article

The prompt is the one of the vulnerability articles; only the description of the parts differs (`investigation_prompt.txt`). 450 to
900 words, below that `SHORT_ON_FACTS`, scene of 80 to 150 words, the same sections. Code writes the first line:

> This investigation is by Microsoft and was published on 14 December 2026. It describes events from early December 2026.

Without a date of this attack there is no article (`EVENT_DATE_MISSING`). The page shows the publisher, the date and a link to the
original above the text and in the sources.

Every sentence names the facts it rests on (`attributions`). Worker and server compare it with exactly these facts:

| Code | What it stops |
|---|---|
| `TARGET_AS_STOLEN` | something targeted or searched for told as stolen, targets told as broken into |
| `CERTAINTY_CHANGED` | a "likely", "may", "low confidence" or "assesses" that is dropped, exchanged or added |
| `NUMBER_NOT_IN_FACTS`, `NUMBER_OF_SOMETHING_ELSE`, `NUMBER_ROUNDED` | a number the facts do not have, have for something else, or have with "about", "more than" |
| `NOT_ATTRIBUTED` | who the attackers are without who says so; a part that never names the publisher |
| `CLAIM_UNSUPPORTED` | a statement about the attack without a fact, a group nobody mentioned, a motive the report does not have |
| `UNKNOWN_NAME`, `CODE_NAME_IN_PROSE`, `SOURCE_COPIED`, `OUR_VOICE` | foreign names, files and functions, fourteen words in a row, "we" |
| `MECHANISM_MISSING`, `SECTION_MISSING` | an article without "How the attack works" or another part |

The worker also asks the model twice about every sentence: does it agree with the facts, and does one piece of it differ (another
account, another victim, a purpose nobody named). What is still wrong after three corrections goes.

## Wire

Protocol 2.5 stays. The brief is `cyberdat-content-investigation-brief/1`, the document `cyberdat-content-document/7`. A worker gets
such a job only when it sends the claim extension `vendor_investigation`; an older worker never sees one. The new worker asks an
older plugin without that word after one refusal. New fail codes: `MECHANISM_MISSING` (one more attempt, then a person),
`EVENT_DATE_MISSING`, `INVESTIGATION_FACTS_MISSING`. No database migration: the switch is row 2 of `c2_import_control`, jobs stand
in `c2_imports` with research item 0.

## What it does not do

* A code comparison cannot see every wrong paraphrase, above all in advice. The editor compares the draft with the original.
* Reports without a date of the attack are lost, also good ones.
* A feed larger than 2 MB is refused by the transport.
* The picture names the publisher, not a product; there is no vendor logo.

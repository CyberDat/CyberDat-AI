# Investigations: the second stream of articles

Owner tasks of 25 December 2026, `c2-investigation/2`. **Prepared, not installed. The import is off until the owner switches it on.**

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

Admin page "C2 investigations": name, feed address, the address articles begin with, other names, products. 25 defaults: the
[address list](../../deploy/c2-import-coverage/INVESTIGATION-ADDRESSES.md) of the package. A publisher without a feed is read from the
sitemap of its own site; title and date then come from the page. A sitemap without times of change is only noted at the first
read, new addresses are read after that. Of a feed above the limit of 2 MB only the first part is asked for (`Range`). The owner adds, changes and removes rows; every change is recorded.
Only public HTTPS addresses without a query are accepted. The list is the WordPress option `cdca_c2_investigation_publishers`;
until it is saved the five defaults apply. The network gate of staging reads the same option, so a new publisher needs no new
patch. A publisher that is taken off the list closes its waiting jobs as well.

Not in the list, checked on 25 December 2026:

| Publisher | Reason |
|---|---|
| Sophos, Trellix | no answer within 25 seconds to a client that names itself as an automated reader (not tried from the server) |
| Akamai | articles and robots.txt answer 403 |
| Fortinet | robots.txt closes the whole site for readers it does not name |
| Proofpoint | the feed has press releases only, the sitemap has only addresses with `?page=`, which the transport does not open |
| Trend Micro | the feed stands on FeedBurner only and its own site does not link it; its sitemap has 17 MB and no dates |

## Which posts

The pass runs inside the existing command `c2 auto tick`, after the vulnerability import and independent of its switch: at most two
publishers and two pages per pass, a feed at most every three hours, five seconds between two requests, robots.txt, HTTPS and
public addresses as in the vendor transport. No new timer.

A post is taken when all of this holds; the first reason against it is written into the audit:

* published in the last 45 days, under the article address of its publisher;
* the title is no advertisement, award, round-up, newsletter, guide, playbook, statistic, trend report, naming note and no advisory
  about a flaw;
* at least 35 sentences, one of them says what the publisher itself found; a second one when the text leans on what others report;
* an attack on somebody in at least a tenth of the sentences; no laboratory research;
* at least six sentences tell what somebody did (`TOO_LITTLE_STORY`), and advice and praise for a product are not more than half of
  the text or twice the story (`MORE_ADVICE_THAN_STORY`);
* no CVE in the title or the first paragraphs or three times in the text (`VULNERABILITY_TOPIC`): that is the other stream;
* not told yet: a report that shares at least two names it keeps coming back to with one told already
  (`DUPLICATE_INVESTIGATION`; a tool many groups use is one name and no proof), or an article about a flaw this report names at least
  twice (`DUPLICATE_VULNERABILITY_ARTICLE`).

A good post waits (`WAITING`) until every feed was read to its end, twelve hours at most. Of several posts about one attack the one
with more sentences about what happened is told, the others become cards (`SIMILAR_REPORT_TELLS_MORE`).

`wp cyberdat-content c2 auto assess --investigations` reads the feeds and shows the decisions while the switch is off. It creates
nothing.

## Which facts

**One article tells one attack.** The model reads the report as a whole, says what it is and lists the attacks in it: name, attackers,
who was hit, tricks. A guide, an advert, or research without victims is refused (`NO_MAIN_ATTACK`), and so is a report that tells no
attack completely. Two break-ins at two victims are two attacks, also when one group did both; a campaign with several tricks is one
when the report tells it as one. Then every sentence gets its attack or none (statistics, what attackers do in general). Code takes
the attack told completely that has the most sentences. Everything after this sees its sentences only: the writer never reads the
others. Every sentence found is looked at once more, with its heading and with what stands before it.

`document.investigation.attack` names the attack, `left_out` the others, every fact carries `attack`. The editor sees both above the
draft. The server refuses a fact of another group, of "a separate case", or with praise for a product (`OTHER_ATTACK`,
`CLAIM_UNSUPPORTED`), and a name in the text that only another attack has (`UNKNOWN_NAME`).

The job holds the text of the report in blocks. The worker reads the main attack in parts of about 700 words. The model names only the
numbers of the sentences that answer who, whom, how they got in, what they did, how it was noticed, what is not known, what to do. Code
copies the sentences. A list entry comes with the line that opens the list; a sentence that points back comes with the one before;
a number comes with the sentence that takes it back. Sentences of advice are never deeds of the attackers. Then the model chooses
once from what was found, and code adds what is missing for 450 words. The dates are asked for separately: this attack, another
one, or a publication.

`document.facts` lists them with block, start and end. The server compares each one with the frozen block.

## The article

The prompt is the one of the vulnerability articles; only the description of the parts differs (`investigation_prompt.txt`). 450 to
900 words, below that `SHORT_ON_FACTS`, scene of 80 to 150 words, the same sections. Code writes the first line:

> This investigation is by Microsoft and was published on 14 December 2026.

It says nothing about when the attack happened: code does not work out a period. The writer gets the dated sentences of the report as
facts. A date in the text needs a fact with the same date in the same sense: a start, an end, one day or month, the two ends of one
period. The page shows the publisher, the date and a link to the
original above the text and in the sources.

Every sentence names the facts it rests on (`attributions`). Worker and server compare it with exactly these facts:

| Code | What it stops |
|---|---|
| `TARGET_AS_STOLEN` | something targeted or searched for told as stolen, targets told as broken into |
| `ATTEMPT_AS_DONE` | "victims", "stole", "demanded", "encrypted" where the report only says tried, targeted or wanted |
| `CERTAINTY_CHANGED` | a "likely", "may", "low confidence" or "assesses" that is dropped, exchanged or added |
| `NUMBER_NOT_IN_FACTS`, `NUMBER_OF_SOMETHING_ELSE`, `NUMBER_ROUNDED` | a number the facts do not have, have for something else, or have with "about", "more than" |
| `DATE_NOT_IN_FACTS` | a date the facts do not have, or have in another sense: "since October 12" told as "on October 12", half of a period |
| `TOTAL_NOT_IN_FACTS` | "in total", "a total of", "overall" where the report does not call this number the overall one |
| `NOT_ATTRIBUTED` | who the attackers are without who says so; a part that never names the publisher |
| `CLAIM_UNSUPPORTED` | a statement about the attack without a fact, a group nobody mentioned, a motive the report does not have |
| `UNKNOWN_NAME`, `CODE_NAME_IN_PROSE`, `SOURCE_COPIED`, `OUR_VOICE` | foreign names, files and functions, fourteen words in a row, "we" |
| `MECHANISM_MISSING`, `SECTION_MISSING` | an article without "How the attack works" or another part |

The worker also asks the model three times about every sentence: does it agree with the facts; does one piece of it differ (another
account, another victim, a purpose nobody named); and, with the passages of the report around the facts, did this really happen, or was
it only tried, wanted, possible or a function of a program. A fact that only says what a program can do, or that runs only on
command, is marked for the writer and has to be told so. When the attack used several programs, every fact carries its program. What
is still wrong after three corrections goes.

## Wire

Protocol 2.5 stays. The brief is `cyberdat-content-investigation-brief/1`, the document `cyberdat-content-document/7`. A worker gets
such a job only when it sends the claim extension `vendor_investigation`; an older worker never sees one. The new worker asks an
older plugin without that word after one refusal. New fail codes: `MECHANISM_MISSING` (one more attempt, then a person),
`NO_MAIN_ATTACK`, `INVESTIGATION_FACTS_MISSING`. No database migration: the switch is row 2 of `c2_import_control`, jobs stand
in `c2_imports` with research item 0.

## What it does not do

* A code comparison cannot see every wrong paraphrase, above all in advice. The editor compares the draft with the original.
* A refusal of the worker (`NO_MAIN_ATTACK`) uses one of the drafts of the day.
* The picture names the publisher, not a product; there is no vendor logo.

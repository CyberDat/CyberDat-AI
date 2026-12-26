# News stream "Main": a trial

What the owner asked for on 26 December 2026: news as a general news site tells them. Runs on the PC by hand, sends nothing anywhere,
is not part of the worker, the plugin or a package. The streams about vulnerabilities and investigations are not touched.

| Step | File | What it does |
|---|---|---|
| 1 | `radar.py OUT.json` | titles, dates and links of six news sites for seven days; nothing else of a feed is kept, no article is opened |
| 2 | `events.py HEADLINES.json OUT.json [FIXES.json]` | Gemma groups the headlines, one event one group; code counts the points; a person corrects in `FIXES.json` |
| 3 | `events-*.json` | a person names the primary sources of an event |
| 4 | `sources.py EVENTS.json FOLDER` | reads exactly these pages |
| 5 | `write.py FOLDER OUT [id ...]` | Gemma lists the facts with who says them and how sure they are, writes, code and a second look compare |

## Rules

- The six sites are a radar. Their articles are not read, Gemma gets their headlines for the grouping and nothing for the writing.
- Facts come from a primary source only: the company, the police, a regulator, a court, an authority, or the researchers who found it.
  Without one that can be read there is no story.
- `robots.txt` is asked first. A site that refuses, or that says `ai-input=no`, is not read.
- What hackers claim stays a claim, a charge stays a charge. `write.py` keeps both with every fact.
- 300 to 900 words, running text, no fixed parts, no scene. The sources stand under the text.
- The graphics card is free for the worker at 06:30, 12:30 and 18:30.

## Points

Two for every further site up to six, up to three for the number of people (100 thousand, 1 million, 10 million), up to two for how
well known the victim is, one when it is still going on. At most twelve.

Tests: `python -X utf8 -m unittest discover -s tests` (no network, no model, invented names).

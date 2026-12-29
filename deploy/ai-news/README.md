# Plugin cyberdat-ai-news 1.1.0

Post type `ai_news`, topics, fields, edit form and checks. The theme 1.8.0, this version of the plugin and the plugin cyberdat-content are installed
together by `../ai-news-full/`. `plugin_package.py` here installs or rolls back the plugin directory alone, for example on a server that never
had it.

* A story becomes public (now or at a set time) only when a logged-in person who may publish saves it and nothing is missing: headline,
  dek, type, three short lines, a key fact, an https source and, for an article, the three common sections. Otherwise it stays a draft
  and the form says why.
* "AI-assisted, reviewed by a human editor" appears after an editor ticked "I have checked this text against its sources". The review
  belongs to exactly that text; any change of headline, dek or fields ends it.
* New in 1.1.0: the optional field `term` {name, text}, one technical term explained in one or two sentences. A story without it is
  stored and fingerprinted as before.
* The places of the former section page (lead, top five, deep dive) are gone from the form. What was stored for them stays in the
  database and is not read any more.
* It fetches nothing, generates nothing and has no REST route or cron job.

Tests: `tests/ai-news.test.cjs` without WordPress; on the local stand `wp eval-file /preview/local/ai-news-test.php` and
`tests/ai-news-browser.test.cjs`.

# AI News prototype (offline)

Prototype for [docs/ai-news/PROPOSAL.md](../../docs/ai-news/PROPOSAL.md). Not part of the C2 worker and not deployed.

* `tools/fetch.py OUT` — downloads the public source pages after a robots.txt check (sources that refuse automated
  access are not used) and saves raw HTML and extracted text **outside git**.
* `tools/build_inputs.py SOURCES INPUTS` — copies verbatim fragments (S1, S2, ...) per story; company "About ..."
  paragraphs are marked `boilerplate`; `as_of` is the day a daily run would have seen the item (the regulation case
  keeps the real run date on purpose: a stale source).
* `ainews.py` — format rules, type hints (`model_release`, `research`, `pricing`, `regulation`, `hardware`), the
  JSON schema for Gemma, deterministic checks and Markdown rendering.
* `run_texts.py WORKER_DIR PROTO_DIR [stories] [outdir]` — gemma4:31b on the local Ollama, draft + at most 2 repairs.
* `run_covers.py WORKER_DIR PROTO_DIR [stories|sheet]` — covers with the C2 worker illustration code (read-only):
  realistic-v3-tech planner, `ai_news` violet light (STYLE.md §8), per-shot framing, plate check with one redraw;
  writes a contact sheet.
* `gpu_guard.py` — no run inside the wake windows (06:30–07:30, 12:30–13:30, 18:30–19:30, plus a margin and the
  expected run time), none while the C2 worker holds a job, and one `/status` through serve before each item.

Source texts, generated texts and images stay in `Documents\cyberdat-ai-news-proto\` (not committed).

Checks (`ainews.check`): `NUMBER_NOT_IN_CITED`, `NUMBER_NOT_IN_SOURCE`, `NUMBER_IN_WHY`, `UNATTRIBUTED_CLAIM`,
`PROMO_WORDING`, `NAME_NOT_IN_SOURCE`, `PERCENT_POINTS`, `INLINE_MARKER`, `STALE_NOT_DATED`, `STALE_ARTICLE`,
`BOILERPLATE_FACT`, `THIN_ARTICLE`, `UNKNOWN_TOO_SHORT`, `SOURCE_COPIED`, `COVER_LINE_LENGTH`, `COVER_LINE_TEXT`,
`HEADLINE_LENGTH`, `LENGTH`, `KEY_FACTS_COUNT`, `WHY_MISSING`, `UNKNOWN_SOURCE`, `NO_SOURCE`. They do not replace
the editor's fact check: the prototype run found two errors that passed the first checker version (see the
proposal).

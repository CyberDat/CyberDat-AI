# AI News prototype (offline)

Prototype for [docs/ai-news/PROPOSAL.md](../../docs/ai-news/PROPOSAL.md). Not part of the C2 worker and not deployed.

* `tools/fetch.py OUT` — downloads the public source pages after a robots.txt check (sources that refuse automated
  access are not used) and saves raw HTML and extracted text **outside git**.
* `tools/build_inputs.py SOURCES INPUTS` — copies verbatim fragments (S1, S2, ...) per story; company "About ..."
  paragraphs are marked `boilerplate`; `as_of` is the day a daily run would have seen the item (the regulation case
  keeps the real run date on purpose: a stale source).
* `ainews3.py` — **format v3** (current): connected prose. headline, dek, short_version (3 items), paragraphs per
  block (What is new, Why it matters, type blocks, What we do not know yet), Sources, key_facts side card,
  vendor_claims; per-sentence source binding in the JSON, no markers in visible text. Type blocks and side-card
  fields per type, JSON schema per type, checks, Markdown rendering, `stats()` (words, paragraphs, lists outside
  short_version).
* `ainews.py` — format v1/v2 (bullet key facts), kept for comparison; v3 reuses its helpers.
* `run_texts.py WORKER_DIR PROTO_DIR [stories|""] [outdir] [module]` — gemma4:31b on the local Ollama, draft + at most
  3 repairs; `module` is `ainews3` (v3) or `ainews` (v1/v2).
* `scenes-ai.json` — the "silicon and intelligence" cover catalogue: framing kinds (macro, object, structure, robot)
  and 3–4 scenes per category, type → categories.
* `run_covers3.py WORKER_DIR PROTO_DIR [stories|sheet] [outdir]` — covers v3: one Gemma call picks 4 different scenes
  for the story and fits the prompts (checked against forbidden subjects, people words, symbolic objects and brand
  names; at most 2 rewrites, then the catalogue prompt); images with the C2 worker code read-only (FLUX via the
  local ComfyUI, plate check with one redraw). Framing, palette (teal + warm amber, no violet, no haze) are replaced
  in this process only; the worker files are not changed. Writes a contact sheet.
* `run_covers.py` — the earlier violet covers (v1/v2), cancelled by the owner; kept for comparison.
* `gpu_guard.py` — no run inside the wake windows (06:30–07:30, 12:30–13:30, 18:30–19:30, plus a margin and the
  expected run time), none while the C2 worker holds a job, and one `/status` through serve before each item.

Source texts, generated texts and images stay in `Documents\cyberdat-ai-news-proto\` (not committed).

Checks (`ainews3.check`): shape — `SHORT_VERSION_COUNT`, `SHORT_VERSION_LONG`, `CARD_HAS_BODY`, `SECTION_MISSING`,
`PARAGRAPH_SIZE`, `LENGTH`, `LIST_IN_PROSE`; facts — `NO_SOURCE`, `NUMBER_NOT_IN_CITED`, `NUMBER_IN_WHY`,
`BOILERPLATE_FACT`, `MERGED_FIGURES`, `KEY_FACT_REPEATED`; visible text — `INLINE_MARKER`, `PROMO_WORDING`,
`UNATTRIBUTED_CLAIM`, `NAME_NOT_IN_SOURCE`, `PERCENT_POINTS`; freshness — `STALE_NOT_DATED`, `STALE_ARTICLE`;
`THIN_ARTICLE`, cover line / headline length, `SOURCE_COPIED`. They do not replace the editor's fact check: in v3 the
manual check found dropped qualifiers and a wrong side-card field that pass every rule (see the proposal).

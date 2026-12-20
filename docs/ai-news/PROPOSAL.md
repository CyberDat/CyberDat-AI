# AI News profile: contract proposal

Status: **proposal only**, for review by the contract owner (Codex) and the site owner. Nothing here is implemented
in the C2 worker, the VPS or the contract. The offline prototype in `prototypes/ai-news/` shows the format on real
public news (see "Prototype findings").

## 1. Scope and how it differs from the cyber profile

AI News is a news feed about the AI industry. It is **not** a security story.

| | Cyber profile (news_story, document/5) | AI News (proposed `ai_news`, document/6-ai) |
|---|---|---|
| Subject | one CVE / vulnerability in a product | one event in the AI industry |
| Sections | hook, what_it_is, what_happened, how_attack_works, what_to_do, unknowns, affected table | headline, lead, key facts, why it matters, context, unknowns, sources |
| Must-haves | CVE, affected versions, fixed versions, KEV state | what is new, who did it, facts from the source |
| Placeholders | `{{cve}}`, `{{kev_date}}`, `{{cvss}}`, `{{affected_table}}` | none in v1 (numbers are copied with their unit and cited) |
| Admission | evidence sufficiency, independence, Blueprint reason | type + freshness + substance (section 6); one first-party source is enough for an announcement, with attribution |
| Tone | defensive, actionable | newsroom: clear, specific, calm; no advice to "patch now" |
| Cover | real technical shot, cyber palette | real AI hardware shot (chips, GPUs, AI data centers, robots), violet palette (STYLE.md §8), plate framing |

Categories (one per item): `models`, `agents`, `ai_coding`, `local_ai`, `open_source`, `ai_security`, `research`,
`hardware`, `generative_media`, `robotics`, `business`, `regulation`, `benchmarks`, `pricing`.

Readers: developers, system administrators, people who run models locally.

## 2. Document fields (proposed `cyberdat-ai-news-document/1`)

| Field | Required | Rule |
|---|---|---|
| `type` | yes | `model_release`, `research`, `pricing`, `regulation`, `hardware` (v1); later `business`, `product_update`, `incident` |
| `category` | yes | one of the categories above |
| `headline` | yes | the essence, ≤ 90 code points, no question, no clickbait; numbers only if a fragment states them |
| `lead` | yes | what is new in 1–2 sentences, names who did it |
| `key_facts[]` | yes, 3–7 | `{text, sources[]}`; specifications, availability, price, license, dates, sizes, benchmark results appear only here or in `context`, each copied from a cited fragment |
| `why_it_matters[]` | yes, 1–3 | own words for the reader; **no new numbers, names or claims** |
| `context[]` | no, 0–3 | comparisons/background **only if a fragment gives them**, `{text, sources[]}` |
| `unknowns[]` | no, 0–3 | what the source does not say; no padding |
| `sources[]` | yes | publisher, title, URL, published date, retrieved date, role (`first_party`, `research_paper`, `regulator`, `independent_media`, `independent_benchmark`) |
| `cover_line` | yes | factual, ≤ 60 code points (same rule as cyber .8), no ellipsis, no question |
| `selection` | yes | `{decision: article|card, reason}` (section 6) |
| `length` | derived | article 250–500 words; long read ("analysis") only for major events and only with ≥ 2 independent sources; card 80–200 words |

Rendering (site): headline, lead, "Main facts" (bullets), "Why it matters", "Context" (if any), "What we don't know
yet" (if any), "Sources". No "What to do" block.

## 3. Type hints (writer guidance, versioned with the profile)

* **model_release** — who released what and the one new thing; then: kind of model/tool, size and architecture,
  where it runs and how to get it (API, weights, apps), price, license, vendor benchmark/speed claims **attributed**.
  Why it matters for developers/admins/local users. Unknowns: independent tests, hardware needs.
* **research** — what was built or found, the headline result as the source states it; who, method in plain words,
  evaluation setup, results with exact units, venue. Keep "percent" vs "percentage points" exactly as written.
  Unknowns: code/weights availability, results outside the paper's tests.
* **pricing** — what changes, for whom, from which date; old/new prices or limits with units, effective date,
  covered and excluded models/tiers, how to opt out. Why it matters by workload.
* **regulation** — which body decided what and the date that matters; the rule in plain words, who must comply,
  deadlines, penalties only if stated, procedural status exactly as the source says (proposed / approved / adopted /
  in force). Unknowns: later steps the source does not confirm.
* **hardware** — who shipped or announced what; product, form factor, specs only from the source, availability,
  volumes, customers as described. Unknowns: performance or prices not given.

## 4. Fact rules

1. **Source-bound numbers.** Every number (benchmark score, model size, parameter count, context length, speed,
   price, percentage, date, version) must occur in a cited fragment, with its unit, without conversion, rounding or
   arithmetic. The check is mechanical (prototype: `NUMBER_NOT_IN_CITED`, `NUMBER_NOT_IN_SOURCE`).
2. **Attribution of claims.** "First", "fastest", "cheapest", "best", "leading", "outperforms", "ahead of",
   "state of the art", "N× faster" are claims of whoever published them and need the claimant in the same sentence
   ("Amazon says …", "according to the researchers"). Vendor-run benchmarks are labelled as vendor-run
   (`UNATTRIBUTED_CLAIM`).
3. **No invented comparisons.** A comparison with another model, company or product is allowed only when a fragment
   makes it. No names that are not in the fragments (`NAME_NOT_IN_SOURCE`).
4. **why_it_matters adds no facts** (`NUMBER_IN_WHY`); it explains consequences of the facts above.
5. **Procedural status is copied, not upgraded.** "Approved by Parliament" is not "in force"; "will apply from" is
   not "applies" unless a newer source says so.
6. **Freshness.** The item states the source date; an announcement older than the freshness window (proposal: 7 days
   for news, 30 days for research) is not presented as new (selection → card or context).
7. **Retell, do not copy** (same SOURCE_COPIED rule as cyber); short quotes only in quotation marks with the speaker.
8. **Forbidden wording** (`PROMO_WORDING`): revolutionary, game-changer, groundbreaking, unprecedented, stunning,
   incredible, blazing, cutting-edge, world-class, industry-leading, best-in-class, "the best model in the world",
   "most powerful" — unless quoted and attributed.
9. **Units and terms.** Percent vs percentage points, input vs output tokens, per-request vs per-1M-tokens, total vs
   active parameters are kept exactly as the source gives them.

## 5. Inputs (what the server would freeze)

Same shape idea as the cyber snapshot, simpler: `sources[]` with role, URL, publisher, published/retrieved dates,
text hash, and `fragments[] {id, text, locator}` copied verbatim; the writer cites fragment ids. Retrieval follows
the existing rules (robots.txt, ToS, HTTPS, byte/time limits); a source that refuses automated access is not used
(prototype: GlobeNewswire answered 403, the company's own press page was used instead).

## 6. Selection: article or card

* **article** when: the type is known; there is a concrete "what is new"; at least 3 source-bound key facts; the
  source is fresh; for claims of superiority there is attribution; for major events (frontier model, binding
  regulation, large price change) preferably ≥ 2 sources (first party + independent).
* **card** (short item, 80–200 words, no cover required) when: a single operating update (deliveries, hires, a
  partnership with no details), a stale announcement, marketing without specifics, or an unconfirmed report.
* **reject** (no item) when: the only source is an aggregator/tracker, the claim cannot be bound to a fragment, or the
  topic is outside AI.
* Dedup: one item per event; later updates of the same event extend the item (proposal: 14-day window as in
  c2-auto-import/1).

## 7. Cover images

Real subjects only (chips, GPU servers, AI data center halls, accelerator boards, robots, a lab workstation), no
metaphors, no people's faces, no logos or readable text; violet AI News light (STYLE.md §8, lavender #B49CFF /
electric purple #9B5CFF with cold white); left ~40 % dark and calm for the plate; the plate check (left 45 %,
score ≤ 1.0) with one redraw, as in the cyber worker.

## 8. Wire and versioning (suggestion)

A separate profile id (`ai_news`), document schema `cyberdat-ai-news-document/1`, validation rules
`ai-news-validation-<date>.1` with a Python reference and PHP parity vectors, like the story releases. The worker
protocol (claim / heartbeat / complete / fail) can stay 2.4; only `input.profile` and the document schema differ.
No change to the cyber profile.

## 9. Open questions for the owner and Codex

1. Should a single first-party announcement be enough for an **article** (prototype: yes, with attribution), or
   only for a card?
2. Freshness windows (7 / 30 days)?
3. Do benchmark tables belong in the document (structured `benchmarks[]` with source binding) or only in prose?
4. Long read ("analysis") format: separate profile later?

## Prototype findings (offline, 2026-12-20)

Five real public items, one per type, gemma4:31b locally, draft + at most 2 repairs against the checker, then a
manual fact check of every sentence against the fragments. Texts and images are not committed.

| Item | Type | Source | Decision | Words | Fact errors after v2 |
|---|---|---|---|---|---|
| Amazon Ergo open-weights model | model_release | About Amazon blog (2026-12-01) | article | 304 | 0 (2 minor imprecisions) |
| Gemini 4 prompt caching price change | pricing | Gemini API docs (2026-12-11) | article | 322 | 0 |
| MIT AlgoPilot | research | MIT News (2026-12-10) | article | 287 | 0 |
| EP AI Act omnibus vote | regulation | European Parliament press release (2026-06-16, stale on purpose) | card | 148 | 0 |
| Blaize X600M deliveries | hardware | Blaize press release (2026-12-16) | card | 155 | 0 |

What the manual check found in the first run, and the rule each finding became:

1. **Percent vs percentage points** (research): "from about 38 percent to 72 percent, an improvement of more than 34
   percent" merged two different sentences of the source and used the wrong unit. All numbers were in the source,
   so the number check passed. → `PERCENT_POINTS` + prompt rule "copy each figure with the wording of its own
   fragment; do not merge figures". Lesson: number presence is necessary, not sufficient.
2. **Stale source presented as news** (regulation): a June press release written as current, as an article.
   → freshness rule with `STALE_NOT_DATED` / `STALE_ARTICLE` (7 days, research 30) → card dated "In June 2026".
3. **Article padded with company boilerplate** (hardware): the "About the company" paragraph became two facts, plus
   an invented comparison with GPUs in "why it matters". → fragments marked `boilerplate`, `BOILERPLATE_FACT`,
   `THIN_ARTICLE` (≥ 4 non-boilerplate fragments for an article) → card.
4. Minor: inline `[S1]` markers in prose, a one-word "unknown", a future price change headlined as "updated".

Remaining weak points (for the contract): Gemma still loosens qualifiers ("previous generation" dropped from a
vendor comparison) and can attach named items to a wrong set ("seven coding benchmarks, including …"). These are
not caught mechanically; they argue for (a) the editor review that stays mandatory, (b) a structured
`claims[] {claimant, claim, scope, source}` field for vendor comparisons instead of free prose.

Covers (4 per item, C2 realistic-v3-tech planner with `ai_news` light, plate check with one redraw):

| Run | Plate zone pass | Note |
|---|---|---|
| worker settings as they are (cyber framing + soft violet tint) | 10 / 20 (1–3 per item) | racks start at ~40 % of the width; violet haze drifts into the plate side |
| AI overrides (prototype only, in-process) | 17 / 20 (3–4 per item) | stricter framing ("left half unlit matte black"), violet light only on the equipment, per-type subject hint |

Proposed for the AI profile: the stricter framing and light sentence above, and a per-type subject hint (hardware
items show the product itself, e.g. an accelerator module on a lab bench). Open issue: without a concrete hardware
subject, items look alike (compute hall / GPU server / workstation / cabinet); the AI catalogue needs more real
subjects (robots, edge devices, chip wafers, lab benches, AI PCs) chosen by type and category.

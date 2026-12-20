# AI News profile: contract proposal

Status: **proposal only**, for review by the contract owner (Codex) and the site owner. Nothing here is implemented
in the C2 worker, the VPS or the contract. The offline prototype in `prototypes/ai-news/` shows the format on real
public news (see "Prototype findings").

## 1. Scope and how it differs from the cyber profile

AI News is a news feed about the AI industry. It is **not** a security story.

| | Cyber profile (news_story, document/5) | AI News (proposed `ai_news`, document/6-ai) |
|---|---|---|
| Subject | one CVE / vulnerability in a product | one event in the AI industry |
| Sections | hook, what_it_is, what_happened, how_attack_works, what_to_do, unknowns, affected table | headline, dek, short version (3 items), What is new, Why it matters, type blocks, What we do not know yet, Sources; key facts as a side card |
| Must-haves | CVE, affected versions, fixed versions, KEV state | what is new, who did it, facts from the source |
| Placeholders | `{{cve}}`, `{{kev_date}}`, `{{cvss}}`, `{{affected_table}}` | none in v1 (numbers are copied with their unit and cited) |
| Admission | evidence sufficiency, independence, Blueprint reason | type + freshness + substance (section 6); one first-party source is enough for an announcement, with attribution |
| Tone | defensive, actionable | newsroom: clear, specific, calm; no advice to "patch now" |
| Cover | real technical shot: server rooms, racks, cabinets, admin desks; cyber palette | "silicon and intelligence": chip and wafer macro, accelerators and GPUs as hero objects, glowing neural structures, robot arms, mini-PCs; **no** server halls, racks, cabinets or desks with monitors; same teal palette with warm amber, no violet, no haze (section 7) |

Categories (one per item): `models`, `agents`, `ai_coding`, `local_ai`, `open_source`, `ai_security`, `research`,
`hardware`, `generative_media`, `robotics`, `business`, `regulation`, `benchmarks`, `pricing`.

Readers: developers, system administrators, people who run models locally.

## 2. Document fields (proposed `cyberdat-ai-news-document/1`, format v3)

The item is **connected prose**, not a list of facts (owner decision 2026-12-20: the bullet format of v1/v2 is
rejected). The only lists are `short_version` and Sources.

| Field | Required | Rule |
|---|---|---|
| `type` | yes | `model_release`, `research`, `pricing`, `regulation`, `hardware` (v1); later `business`, `product_update`, `incident` |
| `category` | yes | one of the categories above |
| `headline` | yes | the essence, ≤ 90 code points, no question, no clickbait; numbers only if a fragment states them |
| `dek` | yes | 1–2 sentences: what is new and who did it |
| `short_version[]` | yes, exactly 3 | the gist for a reader in a hurry, ≤ 20 words each; the only list in the body |
| `sections.what_is_new` | article | 1–2 paragraphs |
| `sections.why_it_matters` | article | 1 paragraph in own words; **no new numbers, names or claims** |
| type blocks | article | section 3; 1 paragraph each, only facts from the fragments |
| `sections.unknowns` | article | 1 paragraph: what a careful reader wants to know and the source does not say |
| paragraph | — | `{sentences: [{text, sources[]}]}`, 2–4 sentences; the fact-to-fragment binding is per sentence and stays in the JSON; **no `[S1]` markers in visible text** |
| `key_facts[]` | yes | side card: `{field, value, sources[]}`, fields fixed per type (section 3); a field the source does not give is left out, never guessed |
| `vendor_claims[]` | if any | `{claimant, claim, scope, sources[]}` for every "first / fastest / cheapest / best / outperforms / N× better"; the same claim in the prose names the claimant in the same sentence |
| `sources[]` | yes | publisher, title, URL, published date, retrieved date, role (`first_party`, `research_paper`, `regulator`, `independent_media`, `independent_benchmark`) |
| `cover_line` | yes | factual, ≤ 60 code points (same rule as cyber .8), no ellipsis, no question |
| `selection` | yes | `{decision: article|card, reason}` (section 6) |
| length | derived | article 300–600 words; card = dek + short_version + Sources (+ side card), no paragraphs |

Rendering (site), in this order: headline; dek; "Short version" (3 bullets); "What is new"; "Why it matters"; the
type blocks; "What we do not know yet"; "Sources"; key facts as a side card next to the text; cover line on the
image plate. No "What to do" block.

## 3. Type blocks and key facts

| Type | Blocks after "Why it matters" | key_facts fields |
|---|---|---|
| model_release | **The numbers** (each result with whose data it is: "Amazon's own runs", "an independent leaderboard"); **How to try it** (where, price, local run) | Model, Maker, Size, Context, License, Released, Runs locally |
| pricing | **What changes on your bill** (before/after, from which date, who is and is not affected, how to opt out) | Product, Old price, New price, Effective date, Who is affected |
| research | **How it works** (method in plain words); **The numbers** (setup and results with exact units) | Authors/Lab, Venue, Code released (yes / no / unknown), Main result |
| regulation | **Dates that matter** (deadlines in date order); **Who must act** | Law, Body, Status, Next deadline |
| hardware | **Specs**; **Who it is for** | Product, Maker, Form factor, Key spec, Availability |

Writer guidance per type:

* **model_release** — who released what and the one new thing; kind of model, size and architecture, where it runs
  and how to get it, price, license; vendor benchmark/speed claims **attributed**. Unknowns: independent tests,
  hardware needs, context if not given.
* **research** — what was built or found, the headline result as the source states it; who, method, evaluation,
  results with exact units, venue. Keep "percent" vs "percentage points" exactly as written.
* **pricing** — what changes, for whom, from which date; prices with units, covered and excluded models, opt-out.
  A change that takes effect later is written in the future tense.
* **regulation** — which body decided what; the rule in plain words, who must comply, deadlines, procedural status
  exactly as the source says. With a stale source the status is "as of the source date".
* **hardware** — who shipped or announced what; product, form factor, specs only from the source; a delivery date is
  not "availability".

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
   active parameters are kept exactly as the source gives them (`PERCENT_POINTS`).
10. **No merged figures.** Two figures from different source sentences joined into one new claim ("from 38 to 72
    percent, an improvement of 34 percent") is an error even if both numbers occur in the source (`MERGED_FIGURES`).
11. **Qualifiers stay.** "previous generation", "so far", "for now", "up to", "in limited preview", "do not represent
    additional orders" are part of the fact; dropping one makes the claim stronger than the source. Not caught
    mechanically yet (v3 finding); proposal: qualifier words of a cited fragment must survive in the sentence.
12. **Side card fields keep their meaning.** A key_facts value is the field itself, not a neighbouring fact (a
    delivery date is not availability; the June status of a bill is not today's status).

## 5. Inputs (what the server would freeze)

Same shape idea as the cyber snapshot, simpler: `sources[]` with role, URL, publisher, published/retrieved dates,
text hash, and `fragments[] {id, text, locator}` copied verbatim; the writer cites fragment ids. Retrieval follows
the existing rules (robots.txt, ToS, HTTPS, byte/time limits); a source that refuses automated access is not used
(prototype: GlobeNewswire answered 403, the company's own press page was used instead).

## 6. Selection: article or card

* **article** when: the type is known; there is a concrete "what is new"; at least 3 source-bound key facts; the
  source is fresh; for claims of superiority there is attribution; for major events (frontier model, binding
  regulation, large price change) preferably ≥ 2 sources (first party + independent).
* **card** (dek + short_version + Sources + side card, no paragraphs, no cover required) when: a single operating update (deliveries, hires, a
  partnership with no details), a stale announcement, marketing without specifics, or an unconfirmed report.
* **reject** (no item) when: the only source is an aggregator/tracker, the claim cannot be bound to a fragment, or the
  topic is outside AI.
* Dedup: one item per event; later updates of the same event extend the item (proposal: 14-day window as in
  c2-auto-import/1).

## 7. Cover images: "silicon and intelligence"

AI News has its own visual language (owner decision 2026-12-20; the violet style of STYLE.md §8 is **cancelled**).

* **Allowed subjects:** chip macro (die, traces, contacts, an accelerator package without heatsink); a silicon wafer
  with its rainbow sheen; a GPU or AI accelerator as a single hero object; a neural network as a glowing structure
  of light nodes and links (volumetric grid, layers; a brain-like form made of light links or circuit traces is
  allowed); robot arms, manipulators, sensors, edge devices; mini-PCs and graphics cards for local-AI news.
* **Forbidden for AI News:** server halls, racks, network cabinets, desks with monitors (that is the Cybersecurity
  News language); an anatomical human brain, humanoid robot faces, a human–robot handshake, doors, locks, hard hats,
  construction sites; people, readable text, logos and brand names.
* **Palette:** as Cybersecurity News — teal with warm amber accents; no violet light, no smoke or haze; the left part
  of the frame unlit black for the plate. The plate check (left 45 %, score ≤ 1.0, one redraw) as in the worker.
* **Hardware hero:** if the news has a physical product (an M.2 module, a board, a chip), it is the main object in at
  least two of the four frames.

Scene catalogue (prototype `prototypes/ai-news/scenes-ai.json`; 3–4 scenes per category, each with a framing kind —
macro, object, structure, robot — that keeps the left half empty):

| Category | Scenes |
|---|---|
| models | glowing neural structure; processor die macro; accelerator module as hero; brain shape of circuit traces |
| research | layered neural structure; robot arm in a lab; board on a test bench; wafer under probe needles |
| hardware | the product itself; chip package macro; silicon wafer; opened edge device with the module inside |
| local_ai | graphics card close-up; mini-PC; graphics card inside a small PC |
| ai_coding | chip with spreading light traces; board with lit signal paths; processor in its socket |
| agents | linked glowing nodes; robot manipulator; sensor head |
| pricing | row of identical chips, one lit; stack of wafers, one lit; tray of chips; row of accelerator cards, one lit |
| regulation | chip under a glass dome; chip in a measuring clamp; die under an inspection microscope; chip in an inspection tray under a magnifier |

Type → categories offered to the planner: model_release → models, ai_coding, local_ai; research → research, agents;
pricing → pricing; regulation → regulation; hardware → hardware. The planner (one Gemma call) picks 4 different
scene ids and fits each prompt to the article (form factor of the product, kind of model) without names; a prompt
with a forbidden word, a person word, a symbolic object or a brand name is rewritten at most twice, then the
catalogue prompt is used.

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

### Iteration 3: prose format and "silicon and intelligence" covers

The same five public items, format v3 (`ainews3.py`), gemma4:31b locally, draft + at most 3 repairs against the
checker, then a manual check of every sentence against the fragments. Texts and images are not committed.

| Item | Type | Decision | Words | Paragraphs | Lists outside short_version | Repairs | Model errors found by hand |
|---|---|---|---|---|---|---|---|
| Amazon Ergo open-weights model | model_release | article | 324 | 9 | 0 | 1 | 1: "previous generation" dropped from a vendor comparison |
| Gemini 4 prompt caching price change | pricing | article | 338 | 6 | 0 | 1 | 1: "shifts the cost from reads to writes" (reads do not change) |
| MIT AlgoPilot | research | article | 331 | 5 | 0 | 2 | 0 |
| EP AI Act omnibus vote (stale source) | regulation | card | 47 | 0 | 0 | 0 | 1: June status shown as current in the side card |
| Blaize X600M deliveries | hardware | card | 55 | 0 | 0 | 0 | 1: delivery date put in "Availability" (prototype field hint was wrong) |

Minor losses fixed by hand as well: "so far", "for now", "not additional orders", "their own data". All fixes are
listed per item (`manual_fixes`); after them every item passes the checker.

What v3 changed and what it showed:

1. Prose works: Gemma keeps paragraphs of 2–4 sentences and the per-sentence source binding without visible markers;
   the percent/points merge of v1 did not come back (MERGED_FIGURES, PERCENT_POINTS).
2. Two checker bugs found by the run: sentences were split after "U.S." (the attribution "According to Amazon" was
   cut off, a false UNATTRIBUTED_CLAIM), and "Released" could not cite the source's own publication date.
3. Not caught mechanically (rules 11 and 12 in section 4): **dropped qualifiers**, an **interpretation that
   contradicts the facts** in "Why it matters", and a **side-card field filled from a neighbouring fact**. These
   keep the editor review mandatory; candidates for automation: qualifier words of a cited fragment must survive,
   and a second model pass "does this sentence contradict the fragments".

Covers v3 (4 per item, scene catalogue + one Gemma call to pick and fit, worker render code read-only):

| Run | Plate zone pass | Note |
|---|---|---|
| run 1, all five items | 17 / 20 | Ergo 2/4: die macro and graphics card reached into the plate; MIT 3/4: wafer probe; MIT "board on a test bench" came back as a second layered neural structure (wrong subject, plate passed) |
| run 2, Ergo and MIT again after two fixes | 8 / 8 → **20 / 20** in total | stricter framing for the macro and object kinds; the fitted prompt must keep the words of its scene (otherwise rewrite, then the catalogue prompt: used once, MIT board) |

Distinct subjects: the five items use five disjoint sets of scene ids (no scene repeats across items), and the
Blaize hero (an M.2 accelerator module, also inside an opened edge box) is in two of its four frames. Visually two
pairs are still close: the accelerator module and the chip macro of Ergo look like Blaize's module and chip macro;
the Gemini "row of accelerator cards" reads a little like a rack front. Proposal: take hardware-hero scenes out of
the models category when a hardware item runs the same day, and replace the card-row scene.

### Iteration 1–2 (bullet format, violet covers; superseded)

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

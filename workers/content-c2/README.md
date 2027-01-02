# Content Agent C2 worker (PC side)

Implements the PC part of `docs/content-agent-c2/WORK-SPLIT-v31.md` against contract commit
`3363b7a5d34d79a0183a57846478bafe4429897f` (v3.1, release `c2-v3.1@2026-12-12.4`): protocol 2.3, document 4, facts policy c2-facts/7, caps c2-caps/2,
product context c2-context/2 pinned by its release id `c2-context/2@2026-12-12.1` and release SHA256 (JCS of
`contexts/release.json`), style c2-style/2, article support c2-article-support/2, admission c2-admission/1, source domains
c2-source-domains/1, illustrations c2-illustrations/2 (2 MiB; c2-illustrations/1, 1.5 MiB, as fallback) with alt list c2-alt/1, prompts c2-prompts/2 (text revision 8). The
worker negotiates exactly this tuple (including the release id/sha and the illustrations policy) before any claim: any
other offer is treated as 426 `UNSUPPORTED_PROTOCOL`, nothing is claimed and `serve` keeps running and prints `WAITING`.
The previous 2.2 / document 3 code (`validate_job_22`, `ContextsV1`, release bf540272) and the historical 2.1 code stay
regression-tested; the worker never sends a document of another revision than the lease's.
The vendor host allowlist and the Microsoft JSON adapter are VPS enrichment (per-environment configuration); the worker does
not fetch anything and does not re-apply the host list (the contract's own explained cycle uses `example.invalid`).
Not connected to any VPS. The staging profile exists but needs owner-provisioned credentials (below).

## Layout

| Path | Purpose |
|---|---|
| `c2worker/jsonutil.py` | strict JSON (no BOM, duplicate names, NaN, surrogates, depth > 32), RFC 8785 JCS, hashes |
| `c2worker/schemas.py` | local draft 2020-12 registry, asserted formats; the 2.1 root files, the v2.2 and v2.3 schemas and the context records are pinned byte-exactly (LF) to the contract commit (`contract-pin.json`, 94 files, plus the context release id/sha) |
| `c2worker/contexts.py` | c2-context/2 (`Contexts`): release.json JCS hash = the pinned release sha, registry / annotations / record hashes, then per snapshot the reference order (release id/sha, record, provenance, product alias, field map, fragments, name annotations); `SourceRegistry` (c2-source-domains/1); `ContextsV1` keeps c2-context/1 for 2.2 |
| `c2worker/document4.py` | document 4 validator: `contract_check` in the reference order and codes (format gate, editor review, target, KEV/NVD CWEs, related CVEs, independent reports, support, attribution roles incl. CERT and researcher, leaves incl. why_it_matters, literal rows) + `worker_check` (stricter worker rules) |
| `c2worker/policy31.py` | c2-admission/1 decision (worker refuses an inconsistent frozen admission), c2-source-domains/1 URL entries, illustration upload lifecycle |
| `c2worker/document3.py` | document 3 validator (2.2 legacy) |
| `c2worker/article.py`, `prompts3.py` | document 4 generation (why_it_matters, CWEs in key facts, related CVEs (wire: exactly the primary CVE per contract v3.1; cards show `card_related_cves`, which never repeats the primary CVE and hides the line when empty), the product named in why_it_matters / what_happened (rule 11), minimum section lengths, CERT / researcher attribution roles; earlier: document 3): plan (lead) -> draft (body + lead fixes) -> verify (fixes), on one model; code builds key facts, the version table, source numbers, [n] markers, attributions and bindings; per-field findings with concrete causes; a verify replacement that adds a finding is reverted; the final document is checked whole |
| `c2worker/facts.py` | c2-facts/5 scanner (Unicode 15.1; list prefixes `- `, `* `, `N. ` are syntax, replaced by a same-length sentinel before the NFC comparison copy with code-point map; ASCII folding; longest ledger alias first, no glued names, then chains, caps, markers); builds fact bindings |
| `c2worker/validate.py` | 2.3 job/result checks (sections, context v2 + key, CWEs, support v2, retrieval URLs, admission, document 4); 2.2 job/result checks (support units, context, document 3, provenance, credentials) and the historical 2.1 job checks (hashes, ledger re-verification, fragment-only ledger, reference links, brief target = scope target, gate) and result checks (model policy, provenance, credentials, facts, references, format and sections of the brief, attributions) |
| `c2worker/attribution.py` | v2.1 claim attribution built by code: exploitation -> CISA KEV, affected versions / fix / workaround -> received vendor bulletin, description -> NVD or bulletin; every entry cites a passage that states its claim (the same lexical explicit-passage test as the VPS, "locator text"; a KEV record without such a passage supports no exploitation sentence); news_explained needs what_happened / who_is_affected / what_to_do entries; a lexical guard (not semantic entailment), failures are `EVIDENCE_INSUFFICIENT` on the wire |
| `c2worker/transport.py` | outbound HTTPS client for the five routes: exact origin, no proxy/redirect, TLS >= 1.2, retries, 429/503 Retry-After, 20/min |
| `c2worker/ollama.py` | loopback-only Ollama (127.0.0.1:11434), structured JSON via `format`, no pull, one model in VRAM |
| `c2worker/prompts.py` | c2-prompts/1, text revision 3: news_brief and news_explained ("Illustration: " label, the six frozen guidance lines verbatim), rules mirroring c2-facts/5 (list items), sources cited by role at most once per section (no "according to" in every line), versions only from the bulletin; verify findings name the cause (marker, verb + name at line start, glued name, unlisted acronym, chain); evidence as escaped untrusted JSON block (fragments only) |
| `c2worker/pipeline.py` | plan -> draft -> verify, at most one fallback restart on the backup, provenance per call |
| `c2worker/story_contract.py`, `story_check.py` | protocol 2.5: the contract's own references, loaded from the pinned files, and the checks of a job and of a result |
| `c2worker/worker.py` | status/claim loop, heartbeat thread (45 s), pause/drain, spool replay, failure handling; job phases (begin, check, generate, local checks, finish) shared by both modes |
| `c2worker/telegram.py` | outbound-only Telegram Bot API (sendMessage only; the updates of the bot are read by the listener on the server); token from the vault, never logged |
| `c2worker/stepapi.py` | step mode for n8n: local HTTP API on 127.0.0.1 (status, claim, generate, verify, submit, fail, illustrate, notify) over the same phases; state in the spool |
| `c2worker/realistic.py`, `c2worker/theme-map.json` | scene planner realistic-v3-tech (default since 19.12, `plan_scenes`; owner: only real technology, no symbolic objects or metaphors): one Gemma call names the system type (web_cms, virtualization, email, cloud, network_device, vpn_firewall, os_endpoint, iot, ai) and writes one 60-100-word prompt per shot - wide (server room / data center), closeup (boards, ports, LEDs, routers, firewalls), workstation (empty IT / SOC desk, screens with consoles, logs, dashboards, for web/CMS an admin panel and code, glyphs without readable text), cabinet (network / server cabinet); doors, windows, keys, locks, gates, helmets, building sites, scaffolding and people are refused by code (`SYMBOLIC`, people words) and rewritten (max 2); missing shots come from `tech_scenes` in `theme-map.json` (4 reference prompts per type). FLUX prompt = scene + per-shot framing right after it (`FRAMING`: the equipment begins right of the centre, the whole left half is dark wall / floor / haze; the workstation has one or two monitors) + one light source + plate space (left two fifths dark) + STYLE.md section 1 palette made photo-real (teal and magenta light, amber accents, smoke haze, crisp focus) + screens rule + no people + no marks. The older v2 planner below stays in the code: style realistic-v2 (STYLE.md section 9): the product type (context key, else product name; ai_news -> ai) selects 6-8 real settings from `theme-map.json` (data: web_cms, cloud, virtualization, email, vpn_firewall, network_device, os_endpoint, ai); settings of the last three articles are not offered (encrypted local history); Gemma reads the whole document + key facts and writes 4 scenes place / product / metaphor / person with the setting chosen from that list (at least 3 different), person only for incident / campaign / research topics, never for a product CVE, 25-45 words (example in the system prompt), main object first, checked by code and rewritten by Gemma (max 2) before any picture; FLUX prompt = scene + one light source + (ai_news: violet #B49CFF) + plate space on the left + editorial thriller-still words + people rule + no logos / brand names / readable text / numbers / signage; no montage; after drawing the left 45 % is measured (brightness, bright objects, edges) and a busy frame is drawn once more with another seed |
| story scenes (02.01.2027, `plan_story`, `look_at` in `c2worker/realistic.py`, `run_mixed` in `c2worker/illustrate.py`) | a Cybersecurity article gets two old shots (the two that were away longest, `old_shots`) and two pictures that tell its story: `attack` (the product or a machine next to it, and what the attack does) and `person` (one person from behind notices what came of it). The site takes the first picture as the cover, so the first one goes round from article to article: old, attack, old, person (`CIRCLE`); the place is kept in the local history, one entry per article, and drawing an article again does not move it. An old cover is never the shot of the last two old covers. Gemma first says what the product is, where it stands, what the attack does and which visible thing shows it, then writes each scene; the code refuses (and lets it rewrite, max 5) a thing that has nothing to do with the product (a second question to Gemma, `belongs`), symbols, server halls and racks, violet, things like a weapon or a torch, a face, a hood or a uniform, a second person, cables in the person scene or in two attack scenes within five articles, a screen as the main thing of both pictures, bright walls, an object and place of the last 12 articles or of the examples, a copied example, a warning triangle when one of the last nine articles had it, and red light unless the evidence has a CISA KEV source (the rule of the label ACTIVELY EXPLOITED; otherwise amber). No upsampler for these two. Then Gemma looks at both pictures without knowing the scene: a face, wrong hands, a weapon, readable letters, a wrong number of people, an unwanted triangle, server racks, a busy left side or a story nobody understands is a fault; the picture is drawn once more with another seed, and if it is faulty again an old shot comes first and the faulty one last. Any error on this way: four old shots and a line of `c2worker.covers` in the log. AI News is not touched |
| `c2worker/illustrate.py` | drawing for both looks (config `illustrations.style` = realistic \| cyberpunk); cyberpunk: Gemma writes 3-4 scenes (private label, FLUX subject, alt from c2-alt/1, screens flag; digits, quotes, CVE ids and names refused -> STYLE.md fallbacks), STYLE.md prefix (cyber or ai_news palette, chroma-key sentence for screens), Gemma unloaded -> ComfyUI -> Gemma warmed again |
| `c2worker/comfy.py` | ComfyUI client, 127.0.0.1 only, no proxy: FLUX 3 Image Klein graph (STYLE.md section 2), starts the portable install with `--listen 127.0.0.1` and stops only its own process |
| `c2worker/montage.py` | screens per STYLE.md section 3: chroma-key panels found, at most 4, harmless code-rendered demo screens rotated per article (nmap, Wireshark packet list, Metasploit banner and help only, Kali uname / ls, nginx access-log tail, htop; a deck seeded by the article seed, no repeat until all six are used; only 198.51.100.x / 203.0.113.x, no logos, no real hosts), glass finish; unreliable panels (hidden corners) become dark panels, a green patch inside an already filled screen is not a second screen; no green left |
| `c2worker/images.py` | letterbox bars trimmed, export hero 1600x900 + social 1200x630 (WEBP, metadata-free) and `check()` mirroring the reference (signature, structural chunks only, single frame, hash, size, lossless re-encode within the negotiated profile cap: 1.5 MiB for /1, 2 MiB for /2) |
| `c2worker/illustrations.py` | upload step: prepare -> PUT (sha256, token header) -> commit -> status; token rotation by idempotent re-prepare, new batch (max 3) on expiry / slot conflict from the same local files; never selects or approves |
| `c2worker/writer.py`, `writer_model.py`, `writer_page.py`, `pagefacts.py`, `versions.py`, `writer.txt` | the writer of document 8: briefing, drafts, check, parts told anew; the talk with the model; the shape of the page; facts by code; the table of versions; all its prompts |
| `c2worker/storage.py`, `vault.py` | owner-only ACL, DPAPI-encrypted spool (requests, the held job, answers of the model) and 30-day journal, Windows Credential Manager (read only) |
| `c2worker/lab.py`, `lab_collect.py` | the archive of the owner: a journal record (30 days) or a refused draft (7 days) goes there, readable and labelled, before it is deleted; `python -m c2worker lab` shows how much there is ([AI-LAB.md](AI-LAB.md)) |
| `c2mock/server.py` | local mock of the VPS routes (127.0.0.1) for tests |
| `tests/` | v3.1: 66 schema + 143 policy vectors, image profiles /1 and /2 (negotiation, fallback, echo, batch binding), realistic-v2 (style choice, prompt bans, person rule, plate space, no montage, upsampler switch), both 2.3 cycles, the illustration cycle, release / admission negatives, illustrations (scenes, VRAM order, montage, export, uploader against the mock, step); v2.2 schema + policy vectors, both 2.2 cycles, context negatives, historical 2.1 vectors (incl. 290 facts vectors), full cycle against the mock, resilience, step API (`python -X utf8 -B -m unittest discover -s tests`) |
| `e2e/` | synthetic v2.1 cards (five base, five long-name) and the end-to-end runner with real Ollama: `run_e2e.py <out> [base\|facts4\|spec.json] [frozen-input.json ...]`; a local card spec (for example pilot evidence plus synthetic bulletin fixtures) builds news_explained / news_brief jobs (outputs only outside the repository) |
| `tools/diff_vps_php.py` | differential check against the VPS PHP checker (run in the pinned offline PHP image) |
| `tools/xcheck_vps_images.py` | worker `images.check` vs the VPS sanitizer (`CDCA_C2_Image::sanitize` of a given VPS commit, pinned offline PHP image) under both image profiles: fixtures, boundary frames 1.37-2.11 MiB, given image dirs |
| `e2e/demo_realistic.py` | realistic-v2 demo on the saved documents: 4 backgrounds per fixture, contact sheet and a preview with a plain TEST plate on the left (not the final design) |
| `tools/xcheck_contract_v31.py` | worker vs the v3.1 reference: 143 policy vectors, boundary images under both profiles, both examples, seeded fuzz of documents, images, URLs and admission (run on an LF checkout; CI) |
| `tools/xcheck_contract_v3.py` | worker vs the contract's reference implementation: 106 policy vectors, both cycles, seeded mutation fuzz (run on an LF checkout; CI) |
| `tools/dump_vps21_inputs.php`, `e2e/fixtures/` | offline dump of the vps-21 parser/scope/ledger path for the three saved bulletins (Drupal, Vates, MSRC RSS); the CISA KEV records are the verbatim catalog entries in `e2e/fixtures/cisa-kev-targets.json` (public feed, catalog 2026.12.10), not the VPS test's synthetic KEV template |
| `e2e/bench3.py`, `run_bench3.py`, `render3.py` | document 3 benchmark with real Ollama on those fixtures (hand-made, labelled synthetic support; context source from the approved release bf540272): time per call, local result check, JSON + text view (outputs only outside the repository) |
| `e2e/bench4.py`, `run_bench4.py` | document 4 + illustrations demo on the same fixtures (2.3 jobs: KEV cwes verbatim from the catalog, origins, c2-context/2, hand-made support v2 and admission; labelled synthetic): text time, local result check, 3-4 variants with scene / generation / export times (outputs only outside the repository) |
| `c2worker/n8nsync.py` | `install`: compares the n8n scenario with `n8n/content-c2.workflow.json` (docker exec, n8n CLI), backs up and imports on a difference |
| `c2worker/watchdog.py` | `watchdog`: local checks + outbound Telegram (6 h repeat, quiet hours, manual pause, recovery); `watch.json` written by `serve` |
| `n8n/content-c2.workflow.json`, `n8n/README.md` | n8n scenario (import) and the owner's instructions (Russian) |
| `e2e/n8n_harness.py` | test bench for the n8n scenario: mock VPS with a control port + worker in step mode |

## Chosen behaviour (where the contract leaves a choice to the worker)

* **Unsupported fact or name in the final text:** no regeneration. PROTOCOL-v2 s.7 allows only plan/draft/verify plus one
  fallback restart, and a fact problem is not a fallback reason. The deterministic checker runs after the plan call (lead
  findings go into the draft call as lead fixes) and after the draft call (findings go into the verify call). A verify
  replacement that adds a finding to a field, or that makes the whole-document check fail in its own field, is reverted to
  the checked earlier text. If the final text still fails: `fail`
  with `LOCAL_FACT_CHECK_FAILED` (non-retryable, human review). Nothing invalid is ever sent with `complete`.
* **Stricter than the contract (own output only):** quotation marks, URLs and code fences are `ACTIVE_CONTENT` (since 2.0);
  a sentence that calls a fixed version affected (no before / prior to / < in front of it) fails the job
  (`LOCAL_VERSION_ROLE` in the local log, `LOCAL_FACT_CHECK_FAILED` on the wire). The cross-check tool shows that without the
  first rule the worker equals the reference implementation on every fuzz case.
* **Context release:** 2.3 pins a separate release id (`c2-context/2@2026-12-12.1`) and its JCS SHA256 from the
  contract, not a commit SHA; the snapshot, every context provenance and the status response must carry exactly these.
  (2.2 legacy: release bf540272, synthetic identifier moved onto it only in tests.)
* **Illustrations (c2-illustrations/1, step `illustrate`, off unless config `illustrations.enabled`):** text first, then
  pictures: scenes by the warm Gemma, Gemma unloaded (keep_alive 0), FLUX 3 Klein via the loopback ComfyUI, ComfyUI freed
  and stopped (if the worker started it), Gemma warmed again. The private scene label goes only into the prepare body;
  FLUX prompts, upsampler captions and seeds stay in the encrypted local manifest. Files are saved before the upload, so a
  failed or expired upload is repeated from the same bytes without redrawing or regenerating the text.
* **Image profile:** every 2.3 request carries `X-CyberDat-Illustrations-Policy: c2-illustrations/2`; the echo headers
  (policy and `X-CyberDat-Image-Max-Bytes`) must match, a missing echo is accepted only for /1. If `status` answers 426
  (an older VPS that offers only /1), the worker switches to /1 once and keeps it until a later 426 switches it back. A
  batch stays on the profile it was prepared with; local files over the current cap are redrawn, never sent.
* **Lossless cap:** the server re-encodes accepted pixels losslessly and refuses a copy over the profile cap (2 MiB for
  /2, 1.5 MiB for /1). The export walks a ladder (WEBP quality 90 -> 60, then a light Gaussian smoothing 0.5 -> 1.8 px)
  and keeps the first step whose exact bytes pass the same check; under /2 FLUX frames pass at step 0 or 1 (no smoothing).
* **Cover look (config `illustrations.style`, default `realistic`):** a realistic photograph as the background; the VPS
  draws the product plate over the left ~45 %. `cyberpunk` keeps the STYLE.md 1-8 look with screen montage. The Qwen
  upsampler (`illustrations.upsampler`, default true) rewrites the prompt inside ComfyUI; the verbatim prompt sent to
  FLUX and the upsampler caption are kept in the local manifest.
* **Reference URL check:** a non-numeric port (`https://host:x/...`) makes the reference raise ValueError; the worker
  refuses it with `SOURCE_URL_DENIED` (counted separately by the cross-check).
* **KEV record of another CVE (worker-local guard, not a contract rule):** every `cisa_kev` source must name exactly the
  job's target CVE (`scope.target.cve`) in its cve_metadata (`cves` / `cveID`) and fragment texts, and no other CVE.
  Otherwise the job is refused before any model call: `KEV_CVE_MISMATCH` in the local log and step API,
  `LOCAL_FACT_CHECK_FAILED` on the wire. The VPS itself binds KEV records by cveID (`cdca_kev_official_fields`).
* **Style findings (advisory, fed to the draft and verify calls):** a headline that starts with the attacker, a sentence
  that only says what the product ships with, and a run of six words repeated from another section.
* **Restart during generation (no saved result):** the job is not resumed or regenerated. The worker reports the job id in
  `status`, waits until the server-side lease expires and is recovered (that attempt counts), then claims normally.
* **Lost ack:** the saved complete/fail body is resent byte-identically (same request_id, submission_id) until an ack or a
  definitive `STALE_LEASE`/`INPUT_CHANGED`/`IDEMPOTENCY_CONFLICT`. No new generation. 401/403 keep the spool and stop.
* **Server 422 on a locally accepted draft:** the draft is not resent; a bounded `fail` (`LOCAL_FACT_CHECK_FAILED`) follows.
* **Clock:** refuses to work if the local clock differs from server_time by more than 120 s.

## Step mode for n8n (`serve`)

`python -X utf8 -m c2worker serve --config <config>` keeps the worker logic in this process and exposes one step per
request on `http://127.0.0.1:<step_port>/v1/<step>` (default 8765; n8n in Docker reaches it as `host.docker.internal`).
Every request needs `Authorization: Bearer <local secret>`; the secret is created by `step-secret` in the Windows
Credential Manager (`vault.step_api`) and pasted into an n8n Header Auth credential. The VPS token and Basic account never
leave the worker. Requests with a browser `Origin` or another `Host` are refused.

| Step | Calls | Repeat after a failure |
|---|---|---|
| `status` | `Worker.status` | harmless |
| `claim` | `Worker.status`, `Worker.claim`, `begin_job` (heartbeat starts), `check_job` | returns the held job; no second claim |
| `generate` | `Worker.generate` (plan -> draft -> verify, fallback) | returns the saved summary; a repeat while running waits for the same run |
| `verify` | `Worker.local_checks` -> PASS (complete prepared) / FAIL (fail prepared, code) | returns the saved verdict |
| `submit` / `fail` | `finish_job` -> spool -> send; then `flush_pending` | resends the saved body (same submission_id / failure_id) until an ack |
| `illustrate` | after `submit` (complete): scenes -> FLUX -> montage -> hero + social -> prepare / PUT / commit; answers counts and timings only (never a scene) | an uploaded batch is not repeated; after a failed upload the saved files are uploaded again |
| `notify` | Telegram message after the ack (draft or failure; with the illustrations state); problems answer `notify_failed`, never fail the job | a sent message is not repeated |
| `notify_error` | n8n error branch: Telegram message with the step and code of the last step error this process recorded (nothing from the request is used); generic `NO_WORKER_CODE` without one | same step+code+job at most once in 6 h |

Responses are summaries (status, duration, job id, attempt, model, fact counts, rule codes), never evidence or article
text. A restart of `serve` goes on with a held job while its lease is live, also in the middle of an article (section "After a
fault the work goes on"). A 401/403 from the VPS or a wrong clock halts the step mode (`WORKER_HALTED`); every claim asks the VPS
again, so nothing has to be restarted once it is put right. The spool is kept.
Run either `run` or `serve`, not both at once (they share the spool and the worker identity).

## VPS pre-submit check (always on since pilot 5)

The `verify` step sends the prepared complete body (the final document exactly as submit would send it) to the VPS
route `validate` after the local check passed: the same identity, `submission_id` and result as complete. It is a dry
run: no attempt used, nothing committed. `presubmit_validate` may only be `true` or left out; `false` is refused at
start (pilot 5 #18/#19: the local contract check passed documents the VPS refused).

- `valid: true`: submit as usual.
- 422: the refused final result is kept in `<data>/rejected` (7 days, private data directory, never in git or on the
  VPS) with the VPS code and field; the log names both. Then a repair without a model call:
  - 2.3: the attribution named by field + claim + role is removed and the prose reassembled (`article.reassemble`);
  - 2.5: document 8 is judged by the same code on both sides: a refusal is one, nothing is repaired.
  The document must pass the full local check again; then `validate` runs again. At most 2 repairs, then an ordinary
  fail (`LOCAL_FACT_CHECK_FAILED`, stage `vps_precheck`), no complete.
- No content verdict (`SYSTEM_ERROR`, 404, 5xx, rate limit, unreachable): `validate` is called up to 3 times (5 s and
  15 s apart; `SYSTEM_ERROR` is not repeated). Still none: `verify` answers verdict `HOLD`, code
  `VPS_VALIDATE_UNAVAILABLE`. n8n takes the fail branch, and `fail` with that code sends **nothing** to the VPS: no
  complete without a verdict, and no fail that would send a good article to human review. The heartbeat stops and the
  lease expires; the VPS counts it as an expired attempt and offers the job again (a worker cannot refund an attempt).
  Telegram: «Задание #N не отправлено: пробная проверка VPS недоступна (…)».
- `complete` refused with 422 after a passing validate: the sent result is kept in `<data>/rejected` the same way.

`complete` answering `SYSTEM_ERROR` (GUARDRAILS release.4: the VPS rolled back, refunded the attempt and holds the job
until a fixed build requeues it) ends the step as route `system_error`: no fail is sent, nothing is resent, illustrate
answers `skipped` (`vps_system_error`) and the notification is «⚠️ Системная ошибка VPS: задание #N».

Rules come only from the imported contract: `document4` reads `v2.3/attribution-roles.json` (c2-attribution-roles/2,
the file the VPS bundles; refused if it differs from the pin) and keeps no table of its own. `tests/test_contract_rules.py`
checks every `kind=role` vector (2709) and every `role-selftest.json` row (12 claims × 7 roles × 31 fields) and the
equality with the reference; `tests/test_v31_contract.py` checks the worker's byte limits and image profiles against
`runtime-policy.json` (c2-runtime/1).

## Local FAIL: record, local repair, check levels

Every local FAIL (pipeline or `local_checks`) writes one `local_fail` line per problem to serve.log: `field`, `rule`
(schema keyword such as `schema:maxLength`, or the contract code such as `UNKNOWN_NAME`) and the validator message
(at most 240 characters). The rejected document and its problems are kept as JSON in `<data>/rejected/` (owner-only ACL
of the data directory, deleted after 7 days, never in git, never sent to the VPS).

The contract allows exactly the three model calls plan -> draft -> verify (PROTOCOL-v2 s.7: no further model call,
every call is in the provenance), so the self-repair is inside them: the verify call gets each finding with its field
and rule, and what still blocks afterwards (document schema, length, version role, the whole-document check) is
repaired by `Pipeline.local_repair` without a model call, only from texts that already exist: the field's earlier
checked text (draft, plan), the frozen server text of its support unit (how_to_check, what_to_do, unknowns), the product
name or a word-boundary cut for a cover line. Only when none clears the field without blocking another one is the
document refused (pilot 4 #16: a 43-character cover hook over the 40 limit; #17: an approved-notes command line read
as one unknown name).

Check levels (`checklevels.py`): BLOCK for every rule except an unknown plain term (numbers, versions, CVE/CWE, dates,
quantities, the CVE <-> vendor <-> product match, any company, group or foreign product); WARN for an `UNKNOWN_NAME`
chain without digits that is no company/group/foreign product; KNOWN for a chain of dictionary terms
(`c2worker/common-terms.json`, data, extended with confirmed terms). The contract (c2-facts/7) and the VPS still reject
every `UNKNOWN_NAME`, so WARN/KNOWN apply only with `"soft_unknown_names": true` (default false, after the VPS accepts
warnings); the term is then kept and listed for the editor (`warnings: [{field, word, rule, level}]`, Telegram line
«Предупреждения для редактора»). Statistics per ISO week (block / warn / known / repaired per rule, with the words):
`<data>/check-stats.json`, `python -m c2worker check-stats --config ... [--weeks N]`.

## Automatic mode: `install` and `watchdog`

After every worker update run `python -X utf8 -m c2worker install --config <config>`:

1. **Scenario sync** (`n8nsync.py`). The C2 workflow in the local n8n container (id `xmtsopCt4DSHNnYQ`) is exported and
   compared with `n8n/content-c2.workflow.json`. The comparison covers node names, types, versions, parameters, credential
   *types* and connections; ids, positions, credential ids/names and metadata do not count. On a difference:
   - the current workflow is saved to `Documents\n8n-backups\<id>-<stamp>.json`;
   - the repository file is imported under the same id and name, its credential references pointing at the credential
     the owner's workflow already uses (same type; exactly one per type, otherwise refused; no secret is read);
   - the workflow is published and n8n restarted, but only when the worker has no job between claim and notify
     (waits up to 30 min);
   - the result is exported again and must equal the repository file.
   An equal but unpublished workflow is just published.
2. **Watchdog task.** Registers the scheduled task `CyberDat C2 watchdog` (every 15 minutes, `pythonw`, no window).

`python -m c2worker schedule off|on|status --config <config> [--reason TEXT]` turns the schedule off / on so that the
running n8n applies it: n8n 2.50.7 registers and drops schedule triggers only at start-up (the CLI `publish:workflow`
changes the database only; pilot 4: no call for 20 min after a bare publish). The command therefore publishes /
unpublishes with the CLI, restarts the n8n container when the worker has no job in progress (waits up to 30 min),
waits for `/healthz` and requires the export to show the requested state. No n8n API key or other secret is used.
It records the intent in `schedule.json` (data dir); `install` records `on` as well. The watchdog then checks the
effect from the worker's own step records:
- after `on`, the first worker step must start within 35 minutes (`schedule_no_calls` otherwise, with the cause;
  "восстановлено: n8n вызвал worker в HH:MM" once it comes); `schedule status` shows `first_call_at`;
- after `off`, a new claim more than 5 minutes later, or the workflow active again, is `schedule_still_running`.

`python -m c2worker watchdog --config <config> [--log FILE]` does one pass and sends at most one plain-text Telegram
message (one line per reason). State in `watchdog-state.json`. It never calls the VPS and never claims.

- A reason that is still present is repeated at most every 6 hours.
- Quiet hours 23:00-07:00 local time: nothing is sent, except an emergency (`docker_down`, `serve_down`, `ollama_down`, `model_load_failing`,
  `comfy_missing`, `comfy_failed`) while the schedule is on and the queue is not known to be empty (the last claim
  `serve` saw handed out a job or failed). Held reasons go out at 07:00 if still present.
- Manual pause (`schedule off`): one message, then silence until `schedule on`, plus one reminder a day at 09:00. A
  workflow active again without `schedule on` is an alarm (`schedule_still_running`), never a silent resume.
- When a reported reason is gone: one line "восстановлено: ...". None for one-off events, none when the reason was
  replaced by its explanation, none for an image failure that only aged out, never for a reason that could not be
  checked in this pass (n8n reasons while Docker is down).

| Reason | When |
|---|---|
| `docker_down` | `docker info` fails |
| `n8n_down` | `127.0.0.1:5678/healthz` is not 200 |
| `schedule_paused` | the workflow is unpublished and `schedule off` recorded it |
| `n8n_schedule_off` | the workflow is unpublished and nobody recorded a pause |
| `schedule_no_calls` | `schedule on` ran, the workflow is active, but no worker step started within 35 min |
| `schedule_still_running` | `schedule off` ran, but the workflow is active again or a new claim came > 5 min later |
| `n8n_workflow_differs` | the workflow differs from the repository file (`install` not run) |
| `ollama_down` | `127.0.0.1:11434/api/version` does not answer |
| `model_load_failing` | Ollama answers but cannot load a model: 3+ load failures in 2 hours and no successful load after the last one (serve records them in watch.json) |
| `comfy_missing` | portable ComfyUI or its workflow file is missing (ComfyUI itself runs only while drawing) |
| `comfy_failed` | the last `illustrate` failed with `ILLUSTRATION_ERROR` caused by `ComfyError` (< 24 h): "check ComfyUI" |
| `images_failed` | the last `illustrate` failed with `ILLUSTRATION_ERROR` for another cause (< 24 h) |
| `images_vps_refused` | `illustrate` skipped (`no_accepted_draft`) because the VPS refused the article: job and VPS code, once per job; nothing without a VPS code |
| `serve_down` | `127.0.0.1:<step_port>` does not answer |
| `n8n_silent` | no step for more than 60 min, none in flight, VPS last seen `running`; not while Docker/n8n is down or the schedule is off |

The status contract has no queue counter and the watchdog must not claim, so `n8n_silent` and the quiet-hours
emergency rule take their picture of the queue from the status/claim answers that `serve` writes to `watch.json`:
times, step names, statuses and codes only.

## Start without sign-in, weekly reboot, boot report (`ops/`, `reboot-weekly`, `boot-report`)

After the CUDA fault of 17.12 (gemma crashed while loading in the flash-attention kernel; only a reboot helped) the PC
is made to come back by itself. `ops/install-boot-tasks.ps1` (run by the owner; asks the Windows password once - the
Microsoft-account password, not the PIN - and hands it only to the Task Scheduler) sets up:

| Task | When | What |
|---|---|---|
| `CyberDat Ollama` | Windows start, no sign-in | `ops/ollama-serve.cmd`: `ollama serve` with the settings the tray app used (127.0.0.1, context 8192, Vulkan on), a new log `%LOCALAPPDATA%\Ollama\server.log` at every start, the five before it stay as `server-<date>-<time>.log` (`ops/ollama-log.ps1`); restarted on a crash (3 x 1 min) |
| `CyberDat C2 worker serve` | Windows start, no sign-in (was: at sign-in) | unchanged action; waits for Ollama up to 300 s; restarted on a crash |
| `CyberDat C2 weekly reboot` | Sunday 04:00, 05:00, 06:00, 07:00 | `c2worker reboot-weekly`: reboots (120 s notice) only without work in flight - no VPS lease, no live local job, no pending submission, no step running; otherwise defers by an hour (at most 3 times), the fourth busy run skips the week. Unknown state (serve silent, VPS unreachable) = busy. Every decision goes to Telegram; state in `<data_dir>/reboot.json`, log `reboot.log`. Does not wake the PC from sleep |
| `CyberDat C2 boot report` | 2 min after every Windows start | `c2worker boot-report`: waits up to 15 min for Ollama, serve and gemma (loads gemma once with ctx 16384 when it is not in memory) and sends the result to Telegram, with "planned reboot" and whether someone is signed in |

A stored password ("run whether the user is signed in or not") and not S4U: the worker secrets are in this account's
Credential Manager and DPAPI, which Windows opens only for a logon with the password. No auto-logon. The Ollama tray
app is taken out of Startup (parked in `%LOCALAPPDATA%\CyberDat\disabled-startup`): it would start a second server and
installs updates by itself. `install-boot-tasks.ps1 -Rollback` restores start-at-sign-in and the tray app.
`c2worker reboot-weekly --dry-run` shows the decision without state, Telegram or reboot. The watchdog task is unchanged
(still runs only while signed in; `install` re-registers it).

## Graceful stop of `serve` (`serve-stop`)

`serve` runs in session 0 since the start-without-sign-in tasks, so Ctrl+C from a signed-in session cannot reach it
(AttachConsole: access denied). The stop works through a flag file instead, from any session:

    python -m c2worker serve-stop --config <config> [--now] [--reason "..."] [--wait 600]

* It writes `serve.stop` in the data directory. `serve` reads it on every step and every 2 s: `claim` answers 503
  `WORKER_STOPPING` (no new job); the steps of a held job still run, and `serve` exits once that job is closed
  (`--now`: right after the step in flight, the held lease then expires on the VPS).
* On exit it unloads the Ollama models and frees ComfyUI's video memory, removes the flag and ends with code 0, so the
  Task Scheduler does not restart it (`Start-ScheduledTask "CyberDat C2 worker serve"` brings it back).
* `--wait N` waits until `serve` removed the flag (exit code 3 if it is still running after N s). A flag written while
  no `serve` ran is removed at the next start.

## Daily statistics (`stats --day`)

    python -m c2worker stats --config <config> --day [YYYY-MM-DD] [--telegram]

* `serve` appends one line per job step to `<data>/job-stats.jsonl` (`daystats.py`): time, job id, attempt, status,
  codes, model name and scenario path only; no article text, no title, no evidence, no token. Lines older than 60 days
  are dropped.
* The report counts the attempts claimed on that local day: claimed, accepted (draft_ready), refused with the fail
  code, the VPS code and the rule codes, held (no VPS verdict, not sent), lease lost; the scenario path
  (`model` / `template_fallback`); the backup model with its reason; generation time and claim-to-ack time (median,
  max); repairs after the VPS pre-check; one line per job.
* Evening Telegram: the watchdog sends the short text once a day from 21:00 local time (before the quiet hours) when a
  job was claimed that day or the n8n schedule is on; `--telegram` sends it by hand.
* Sleep + wake mode: the PC is usually asleep at 21:00, so the last wake session of the day (started at or after the
  last `wake.times` entry) sends the same day text right before it suspends the PC, outside the quiet hours, and
  records `stats_sent_on` in the watchdog state; the watchdog then does not send it again. When the session stays
  awake (owner at the PC), the watchdog sends it at 21:00 as before.

## Night mode: `night on|off|now|status`

Articles are written from 00:00 to 10:00 local time, by day the PC is free. The loop lives in `serve`, which starts without a
sign-in; neither n8n nor Docker is needed. `nightmode.py` hours, switch, files; `night.py` the loop; `owner.py` the owner at the
PC; `card.py` the video memory; `nightswitch.py` on and off.

```json
"night": {"from": "00:00", "to": "10:00", "input_minutes": 15, "gpu_busy_percent": 30}
```

All keys are optional (these are the defaults). A change needs a new start of `serve`; after `from` also `wake install`.

* **On:** `python -X utf8 -m c2worker night on --config <config>`. Switches the n8n schedule off (scenario and container stay), gives
  the wake task one trigger at 00:00 with a limit of 14 hours, takes Docker Desktop out of the autostart when n8n is the only
  running container (otherwise it names the others and leaves it), puts the shortcut "Написать статьи сейчас" on the desktop.
* **Back:** `python -X utf8 -m c2worker night off --config <config>`. The old order: n8n every 30 minutes, the windows of `wake.times`
  with a limit of 4 hours, Docker Desktop in the autostart if `night on` took it out, evening statistics. When Docker does not
  run, it is started first. Nothing else has to be changed; `serve` notices the switch by itself.
* **The windows on the site** (admin page "PC wake windows") are set by the owner: one window 00:00 with night mode, 06:30, 12:30 and
  18:30 without. Otherwise the server reports a PC that did not wake up.
* **The night.** `serve` takes a job, does the same steps as the n8n scenario and takes the next one at once; AI News comes in the
  same claim. An empty queue is asked again every 15 minutes until 10:00. After an error no new job for 15 minutes; an article
  already begun is saved by `Finisher` as before. The error message goes out at most once in six hours, as before. At 10:00 nothing
  new is taken, the article in work is finished, then Gemma and ComfyUI leave the video memory.
* **`/status`** goes out right after 00:00, in a thread of its own, without a model and also with the owner at the PC.
* **By day** `claim` answers `no_job` / `night_only` to everybody, without a call to the server and without a model. The start of
  `serve` and the boot report load no model by day. `c2worker run` and `schedule on` refuse while night mode is on; `install`
  leaves n8n alone.
* **The owner at the PC** (checked before each article, then every 5 minutes): keyboard or mouse in the last 15 minutes, or the
  video card at 30 % or more (the middle of 7 samples). Then no new job, and the models leave the video memory. Claude Code, Codex
  and VS Code do not count. How session 0 sees the input: `KUSER_SHARED_DATA.LastSystemRITEventTickCount`, the time of the last
  input at this PC, readable in every session. `WTSINFO.LastInputTime` is always 0 for the console, `GetLastInputInfo` knows only
  its own session. The watchdog task runs in the session of the owner and notes both values every 15 minutes
  (`owner-input.json`); when they differ by more than a minute the counter is not used. Nobody signed in: no owner. Not
  readable: the work goes on and the morning message says so. The trace of our own wake timer does not count as input.
* **Room on the video card** (`card.py`, before each new article and after each load of the model; also with `night now`). In the night of
  01.01.2027 a browser held 30 GB, Ollama reported 30.3 GiB free and the model ran 20 to 40 times slower. So the worker asks Windows itself:
  the counters `GPU Process Memory / Total Committed`, by process. More than 12 GB held by other programs: the model is not loaded at all.
  Otherwise one short question: under a quarter of the usual speed (1800 tokens a second read, 150 told), twice in a row, is slow.
  In both cases no job is taken (`no_job` / `video_memory`), no attempt is used, the model leaves the memory, and five minutes later it
  looks again. An article that is being written is finished first.
  * At night with nobody at the PC: when the biggest holder is the graphics process (`--type=gpu-process`) of Chrome, Edge or another
    Chromium browser with 3 GB or more, this one process is ended, twice a night at most. The browser starts a new one by itself; windows and
    tabs stay. Nothing else is ever ended. By day, with the owner at the PC or when the input cannot be read, nothing is ended.
  * Telegram, each once a night: what holds the memory and «Освобождаю», «Освободил, пишу дальше», or what the owner can do. Names of
    programs and numbers only; no title, tab or address is read.
  * The limit of 12 GB was measured with a program that held more and more: up to 11.4 GB the model kept its speed (Windows puts aside what is
    not in use), from 13.5 GB on reading fell to 90 tokens a second.
  * An article whose time ran out says so («кончилось время статьи») instead of blaming the loading of the model.
* **`night now`** (the shortcut) writes the whole queue at any time, also with the owner at the PC, then unloads the models. With
  `--follow` it shows the steps; the window may be closed. After three errors in a row it ends.
* **Sleep.** `serve` keeps the PC awake in the night. The wake session waits for the end of the night and the morning message only
  when our timer woke the PC, and then decides by the rules below. It needs neither Docker nor n8n and sends nothing.
* **Weekly reboot.** From 20 minutes before each of its hours until 5 minutes after, no new article is begun, so that the reboot is not
  put off; `serve` goes on after it.
* **Telegram.** Messages about articles as before; one message in the morning after the last article: how many of Cybersecurity and
  AI News, what failed, how long the work waited for the owner. No evening statistics.
* **The Russian text for the owner** (`translate.py`, `translate.txt`, `russian.py`). As soon as an article is on the server Gemma
  translates it: title, line below it, every text the reader sees, a few at a time with the whole article before its eyes. The server
  cuts the page into texts and names them (`includes/telegram/text.php` of the plugin), so the two sides never disagree about what
  belongs to an article. Code compares each text with the original: numbers, versions, CVE, dates in one form, names, commands, a lost
  “not”, a lost part, a Latin word the original does not have. A part of an English compound and the singular of an abbreviation are no
  new words: “root-level” may give “root”, “APIs” “API”. What does not agree is asked for once more with the reason, then it stays English. The English article is not
  touched. About half a minute an article.
  * When the queue is empty, drafts that already wait get theirs: the freshest first, ten a night, only those the one button can
    approve (the server chooses). Before each one the owner is looked for; new articles come first.
  * The way: protocol `tr-1` beside C2 with the same addresses `status`, `claim`, `complete`, the same keys and the same limit of
    requests. The C2 contract is unchanged. A server that does not know it answers 426: nothing is translated, nothing is reported,
    the article is not affected. It is asked again with the next article, and once an hour while the queue is empty.
  * The message «Черновик готов» of the PC is left out when the draft has its pictures and the server says that it sends the article
    itself (`status` of `tr-1`: its Telegram is on and its listener is alive). Without that answer the old message comes. Errors and
    the message of the morning always come from the PC.
  * `getUpdates` belongs to the listener on the server alone. `telegram-chat` therefore asks the bot nothing any more; the id of the
    chat is typed in (`--id N`).
  * By hand, without sending anything: `python -X utf8 -m c2worker translate-file TASK.json OUT.json`.
* **Watchdog.** Not a word about Docker, n8n and the schedule. `night_silent`: `serve` has not asked for a job for more than an hour of
  the night, without work, the owner or a pause as the reason; sent at once.
* Files in the data directory: `night-mode.json` (the switch), `night-now.json` (an open request), `night.json` (the current night).

## Sleep + wake mode: `wake` and `session`

The PC sleeps between work sessions; Windows wakes it on a timer. No inbound connection, no Wake-on-LAN, no reboot.

```json
"wake": {"times": ["06:30", "12:30", "18:30"], "max_jobs": 3, "idle_minutes": 15, "gpu_busy_percent": 30,
         "services_wait_minutes": 10, "sleep_wait_minutes": 30, "job_timeout_minutes": 60}
```

All keys are optional (these are the defaults). Change the times in the config, then run `wake install` again.

- `python -X utf8 -m c2worker wake install --config <config>` registers the task `CyberDat C2 wake`: one daily trigger
  per time, "wake the computer to run this task", runs only while the owner is logged on (locked is fine), no late
  catch-up of a missed run. `wake enable|disable|remove|status` manage it.
- `wake power` reads the power plan: wake timers must be allowed (`RTCWAKE` = 1 on AC). Sleep -> hibernation after N
  minutes (`HIBERNATEIDLE`) must be 0 on AC: a timer does not wake every board from hibernation, and a night between
  18:30 and 06:30 is longer than the default 3 h. Fixed on the owner's PC 14.12 (`powercfg /setacvalueindex
  SCHEME_CURRENT SUB_SLEEP HIBERNATEIDLE 0`, was 10800). The board offers S3 and hibernation, no Modern Standby and no
  hybrid sleep, so `SetSuspendState(hibernate=False)` gives S3.
- `python -X utf8 -m c2worker session --config <config> [--log FILE] [--test] [--no-sleep]` is one session (the task
  runs it):
  1. keeps the system awake while it runs, reads the last wake (System log, Power-Troubleshooter event 1: time, source);
  2. waits up to `services_wait_minutes` for Docker, n8n `/healthz`, Ollama, the worker step API and the ComfyUI files.
     They start on their own: Docker Desktop and Ollama at logon, the n8n container `restart=unless-stopped`, `serve` by
     its logon task; ComfyUI runs only while drawing (the worker starts it);
  3. one status step through `serve` (the VPS `/status` call): the heartbeat for the VPS watchdog, below;
  4. drains the queue **only when `schedule.json` says `on`** (`schedule on`): runs the C2 workflow in n8n job by job
     (`n8n execute`) until a claim hands out no job, a claim fails, or `max_jobs` jobs ran. With the schedule off it
     drains nothing;
  5. **puts the PC to sleep only when this task's own wake timer woke it for this window** (wake source type 8 that
     names `CyberDat C2 wake`, within 15 min before the session). A PC that was on before the window, or that a
     person or another timer woke, is **never** put to sleep (owner 20.12: the 06:30 and 12:30 sessions had put a
     working PC to sleep under Claude Code and Codex). After its own wake the PC still stays on when: the sleep guard
     is off (`sleep-guard off`); a job is between claim and notify; there was keyboard/mouse input in the last
     max(`idle_minutes`, 15) minutes; `claude`, `codex`, `Code` (VS Code) or `ssh` runs (an unreadable process list
     also keeps it on); another program holds a power request (`powercfg /requests` - it needs elevation, the task
     runs with limited rights, so this check is skipped and recorded as `power_requests: unavailable`); ComfyUI has a
     queue while the worker is idle; the GPU is above `gpu_busy_percent` (3 samples; unreadable = not busy).
     "Not our wake" and "guard off" end the session at once; the other reasons are waited for up to
     `sleep_wait_minutes`. After a timer wake Windows resets the input counter by itself (14.12: 26 s after the wake),
     so no input later than 60 s after our timer wake counts as "nobody there";
  6. one Telegram message only for a session that goes to sleep or has something to report (a service that did not
     come up, a failed status call, a stopped drain): `ПК проснулся в HH:MM, сделано N статей, ушёл в сон.` A cancelled
     sleep is not a message of its own: the reason goes to `wake.log` (`session: сон отменён: ...`),
     `wake-history.jsonl` and the evening day statistics (`сон отменён: 12:30 — ПК был включён до окна, активны: VS Code`).
- `python -m c2worker sleep-guard off|on|status --config <config>`: `off` forbids the worker to put the PC to sleep at
  all until `on` (`<data_dir>/sleep-guard.json`); `status` prints the same as `check --status` below.
- `python -m c2worker check --config <config> --status` also prints who woke the PC last (the worker's timer or not),
  the guard, and whether a session ending now would put the PC to sleep, with the reasons.
  The session is kept in `wake-session.json` and appended to `wake-history.jsonl` (data dir).
- The watchdog skips its pass while a session is still bringing the services up (state `starting`, at most 15 min).

**VPS watchdog (Codex, VPS side).** A missed wake (PC off, no power, task not run) cannot be reported by the PC itself.
Every session makes one `POST /status` (the C2 worker route) with this worker's key within `services_wait_minutes` + 2 minutes of each wake time,
also with the schedule off. The VPS needs: the wake times (06:30, 12:30, 18:30 local time of the PC, Windows zone W. Europe Standard Time - configure on the VPS,
the worker does not send them); per worker, the time of the last authenticated `/status` or `/claim`; when no such call
arrives between T and T + 20 min, one Telegram message "ПК не проснулся в HH:MM (нет /status от worker <id> до HH:MM)",
once per window, and "ПК снова на связи в HH:MM" at the next call. No inbound connection to the PC is needed.

## The writer / document 8 (protocol 2.5)

Written for a junior or a student of IT security: the real term for every technique, flaw and tool, the one the source uses, no
pictures from everyday life, no invented people. One way for a vulnerability and for an investigation; only the source differs.
Only the local model and code, nothing else.
`c2worker/writer.py` is the way from the job to the page, `writer_model.py` the talk with the model, `writer_page.py` the shape of
the page, `pagefacts.py` the facts made by code, `versions.py` the checks of the table, `writer.txt` holds every prompt (frozen, a
test holds the SHA-256).

1. **Facts by code** (`pagefacts.py`): the update for every branch, what the vendor wants on top, versions without a fix, the
   deadline of CISA, whom to ask when there is no fix, and the vendor's own words on who is affected. They go onto the page as
   they are and to the writer as `CHECKED`. A release the record does not name but a sentence of the advisory about the update
   does is taken from there. **Every vulnerability has the table "Who is affected"** (Component, Vulnerable, Fixed). A whole table
   of the server stays as it is, unless it misleads: a row that packs the fixes of several branches is taken apart. One row is
   one branch and one fix, the branch stands beside the product ("Grafana 10.4.x"), a cell of versions does not name the product
   again. Where the source gives the fix of a branch but no affected range, the row says "before" that fix and the editor gets a
   yellow mark. Without a table, or when a fix is missing, the model reads the bulletin and then the CVE record and
   names the rows; `versions.py` holds them against the texts, the same way for every vendor: a version stands there word for
   word, every affected branch has one row, a fix belongs to the same component and branch and lies in no affected range. A table
   that does not pass is asked for again with the reason, then code reads the lists itself. A fix that does not pass is an empty
   cell ("No fix named") and a yellow mark. A fixed release without a row goes into "What to do", which never repeats the table.
   That the vendor names no fix is said only when its bulletin was read; with the CVE record alone the page says just that.
2. **Briefing**: before the first word the model answers what a good reporter asks: how far did it go, who is at risk, what does
   an attacker need, what do the attackers get, and *where would a hurried colleague get it wrong*. The last one is worth most: on known records it names
   nearly every condition and every mix-up that earlier writers got wrong. Who is at risk and what the attacker needs are two
   questions, because one question for both made "authenticated local users" the victims. A setting belongs to those at risk only
   when the source says that it decides; what it merely advises, or saw at one victim, would draw the circle too small. Of five
   openings it takes the one that makes a reader go on, among those the check holds for true. It names up to three terms a junior
   does not know, each with an explanation of up to ten words. And it copies the advice of the source word for word, and code
   looks every passage up. A source that shows none is read again part by part, the end first. The writer hears the answers as
   facts it has to keep to. What the check takes for wrong is left out.
3. **Drafts**: the whole page in one breath, after two finished pages of invented stories that show how it is told. Three times.
   Only the paragraphs in front of the cards are written later (step 6).
4. **Check**: a yes/no question holds every sentence against the source, in a session of its own that does not know who wrote it
   but has the briefing beside the sentence; the probability of the first word is the answer. It notices a wrong term as well (28
   of 30 exchanged ones, and none of the 14 right ones). When the page has a table of versions, a version number in the text
   counts as a doubt: who is affected is told by the table, which code makes. More questions find a sentence that takes the
   attacker for the victim or draws the circle of those at risk too small, one that only repeats the story, and an order to the
   reader outside of "What to do". Code remarks what a reader notices first: a headline without its product, a story that opens
   like a bulletin or like the last ones, a sentence of the source, a rare term without its explanation, a text too long for its
   place. Every part of the page comes from the draft where the least was found.
5. **Careful**: the writer hears what was found and what the source says instead, and tells those parts anew as a whole, so that
   one sentence still follows from the other. A new part is taken only when the check finds less in it. Twice, and a third time
   for a grave doubt.
6. **Complete**: "How the attack works" begins with three paragraphs, 120 to 200 words together: how the technology works when all
   is well and why one side trusts the other, what is wrong here, what follows from it. What "should" protect the system is told
   only when the source names it: general sentences were wrong where the writer looked for a protection. A sentence of the third
   paragraph that only tells the second again goes. Two questions with the source hold the first paragraph against the flaw itself:
   a sentence after which the flaw could not happen looks right without the source. They are written on their own, when the rest of the page stands. A sentence
   about the product, the attack or the victims is held against the source like every other. A sentence that only explains a
   technology or a kind of flaw cannot stand in the source; it is recognized by a question of its own (one with the name of the
   product never counts as general) and gets another one: is it technically right? That is asked twice, in a session without the
   source, as "is it right" and as "is there a mistake a student would learn": on 60 sentences this found 29 of 30 wrong ones and
   doubted 3 of 30 right ones. Numbers, versions, dates, standards and foreign names are refused there by code as everywhere; names
   of protocols and formats are allowed (`technology` in `page-checks.json`). The section then has three cards or four, the last one is what the attackers get. For a source that does not
   tell the attack step by step they are the way in, the use of the flaw and the gain. A card is checked like every sentence and
   does not repeat the story; when one is lost, the cards are asked for on their own, and at last code makes them of the answers
   of the briefing. When the source does not say what the attackers get, the editor gets a mark. A sentence that is still wrong about those at risk gives way to the two answers of the briefing. "What this
   means" first tells the next step of an attacker, then for whom it is urgent and why ("because"); when it only tells the attack
   again, it is asked for on its own, and when nothing true comes, the editor gets a mark. A next step the source leaves out is
   judged like a general sentence. "What it is" that speaks of the flaw instead of the product is asked for once more. The title
   of a CWE is never a noun ("has a deserialization of untrusted data vulnerability"): code finds it, the writer says it with a verb,
   and a sentence that still has it is written anew on its own. "What to do" is never empty: advice the writer left out is quoted, and without any
   the page has one line of code. "X gives no advice in this report." stands there only when every look at every part was sure of
   it, else the line sends the reader to the original. When the report says that a fix is out, the line quotes it.
   Below the table stands at most one sentence of our own, up to 25 words: the setting or condition that makes a system
   vulnerable. It is held against the source like every sentence, and turned round: can a system without it be attacked all the same, there
   is one more try and else no line. Without a condition there is none either. "What we don't know"
   has only what a reader would ask and nothing the page answers elsewhere; that the advisory leaves something out is said only when the job holds the advisory. Empty, it is left out. An explanation in
   brackets says what a thing is, not how an attacker uses it.
7. **Code** compares five things with the source (`v2.5/page_reference.py`, data in `page-checks.json`): numbers, versions, dates,
   names, text taken over word for word (the model is asked once to say it in its own words, then it is a mark). A label of our own
   prompts (`SOURCE`, `FACTS`, `CHECKED` ...) stands in no field: such a place is written anew, and goes when that fails. A sentence with an invented one goes, the headline stays and is marked. An item of "What to
   do" has the number of its line of advice; without one it goes. They are attackers in the text. An
   explanation the writer forgot is put in behind the first use of its term, and one he wrote twice stands once.

8. **Settle**: every sentence of the finished page is read once more. What is doubted, told stronger than the source has it, copied or
   too long is written anew, with what is wrong about it, and checked again, twice at most; a paragraph of the explanation once and as
   a whole, so that its thoughts still follow from each other. A sentence the source has nothing of, one that only says again what the
   story has told, or a general one that stays wrong, goes. The first question of the check doubts many a right sentence because it is short; two more
   questions decide then (would the vendor ask for a correction, does the source bear it out). On 28 right and 33 wrong sentences they
   told all of them apart. At the end code writes the third point of "In 30 seconds" for a flaw: what to do now ("Update X to 2.1 or
   3.0.4 now.", with many branches "to the fixed release of your branch"), without a fix the first advice of the source. The title of a card is too short for the first question and gets only these two.
   **The headline** is asked for on its own: three of them, one begins with the way in, one with the product, one with what the victim
   loses; of a campaign with a named group there is a fourth that begins with this group. Code looks at the first word, the length, the product and the check of the facts, and asks once more with
   what was wrong; a flaw never begins with “Hackers”. Of those that pass, the model picks the strongest, but what the last headline began
   with, or two of the last four, steps back, so that the stories do not all sound alike. Only the first card begins with “Attackers”: code
   takes the word off the others, and the last one names what the attackers have in the end. Signs of a record stand in words with the same
   ends: “<= 1.3.20” is “through 1.3.20”, “4.35.0 through 4.35” is “4.35.x”. A row the server prints itself keeps its signs.

* About two minutes for a page when nobody else uses the graphics card (some 250 short answers); `total_generation_seconds` of the job
  is the limit.
* Marks (`document.marks`). The owner sees only what a person has to decide, in Russian, with a link to the source and a jump to the
  place (`includes/page-marks.php` of the plugin): `UNCONFIRMED` (a fact that could be neither confirmed nor corrected),
  `SOURCES_DIFFER` (two publishers contradict each other; the fixed releases are compared by code, `versions.fixes_differ`), `NO_BULLETIN` (only the CVE record came), `TABLE_GAP` and `TABLE_GUESSED`
  (the table of versions is not certain), and an invented number, version, date, name or quotation that is still there. All others are
  notes about our own work, folded below and kept in the journal: `DOUBT`, `REMOVED`, `COPIED`, `LONG`, `NO_ANSWER`,
  `SHORT_ON_FACTS`, `LONG_SOURCE`, `UNSURE`. Nothing is cut, no draft is thrown away.
* A source that does not fit into the context of the model is read in pieces: the model names the lines the story needs, the
  lines stay as the source has them, the draft is marked `LONG_SOURCE`. Ollama would cut it off without a word.
* The provenance has one line for the drafts and one for the checks, with the sums of their answers. The journal on this PC keeps
  every answer, what was found and what the writer made of it.
* A job fails only when three answers in a row were no page (`INVALID_MODEL_JSON`, the VPS gives it again) or the source is empty
  (`WORKER_INPUT_UNREADABLE`).

## After a fault the work goes on

* **Every answer of the model is kept** (`spool/answers-<input>.bin`, encrypted) until the VPS has acknowledged the result. After
  a lost lease, a crash, sleep or a reboot the next attempt at the same input goes on behind the last answer; a finished page is
  there at once. The same answers can never become two drafts: they end with the acknowledgement, and a rewrite the owner
  wants starts from nothing.
* **Ollama** gone, silent or breaking off in the middle: the writer asks again after 2, 4, 8 … 30 seconds as long as the job has
  time. Rubbish is asked again twice, then the draft goes on without it.
* **The VPS** answers 429 or 5xx: a heartbeat goes on while the lease is valid; a pause of more than 60 seconds is told to the
  caller and not slept. A claim whose answer was lost is asked again under the same id. A job the VPS has set aside, or a
  request it cannot read (`spool/refused-*.bin`), does not stop the next one.
* **After a restart** of `serve` a held job goes on in the same attempt while its lease is live. `serve` starts without the VPS,
  with a wrong clock or a refused key and asks again with every claim.
* **`Finisher`** (stepapi.py): when no step came for two minutes, it does the remaining steps of a held job itself (generate,
  verify, submit, illustrate, notify), later and later after an error. It never claims.
* The owner gets a message when the third lease of a job is lost, because the VPS gives it to nobody again.

## Protocol 2.5: one vendor bulletin or one investigation (config `"protocol": "2.5"`)

Contract `feat/article-explained` @ fec505e (release `c2-bulletin-identity-20261226.14`; files `schemas/content-agent-c2/v2.5/`, pinned in `contract-pin.json`). A job is one vendor bulletin with
1-8 CVEs of one product or one product family, or one investigation of a listed publisher (`c2-investigation/2`). The article is
document 8.

* Wire: every body `.../2.5`, capabilities `protocols ["2.5"]`, `c2-facts/14`. One protocol per process: a 2.5 worker never claims a
  job of another protocol (profile `no_worker_downgrade`).
* Job check (`story_check.validate_job25`): the v2.5 job schema, the hashes, then the contract's own predicates:
  `group_reference.validate_group` or `investigation_reference.validate_input` (`UNSUPPORTED_PROTOCOL`, `TARGET_MISMATCH`,
  `SOURCE_ORIGIN_INVALID`). A job the VPS has frozen under its hash is not refused because this side would have cut a row of a table
  or named a term differently. What does not pass is reported as `WORKER_INPUT_UNREADABLE` (next section).
* Result check (`story_check.validate_result25`): schema, hashes, size, credentials, and `page_reference.validate_document`:
  `covered_cves` are exactly the ones of the job, in their order; the sources are those of the job; no text is a link or a script.
* Claim: `worker_version` is the build that runs (`c2worker/build.py`: the commit SHA; with uncommitted worker or contract files
  `<sha>.d<hash>`; without git `src-<hash>`), and `capabilities.extensions: ["group_cve_facts", "vendor_investigation"]`. A plugin before
  release .8 refuses the second word with HTTP 400; the same claim is then asked without it.
* Source registry: `c2-source-domains/5` (`identity/source-domains.json`). Jobs frozen under `/4` stay readable.
* Telegram: the draft message names every covered CVE, or the publisher of an investigation. A job with no `human_reviewed`
  fragment outside CyberDat context gets the line "Оценка темы: автоматическая", and `stats --day` counts it. Never used for any decision.
* `"wake_status": true` (default false) adds `wake: {enabled}` to every `/status` (WAKE-WATCH c2-wake/1) from the state of the task
  "CyberDat C2 wake", and `c2worker wake enable|disable` then sends one `/status` through `serve`.
* The writer before 26.12.2026 (documents 5 to 7) is gone; its config keys `story_writer` and `story_scenario` are accepted and have no
  effect. It is in the git history up to the commit before its removal.

## Input this worker cannot read (2.5: `WORKER_INPUT_UNREADABLE`)

Contract 0f575e1 (WORKER-INPUT-UNREADABLE.md). A claimed 2.5 input that does not pass the pinned schema, the contract's
input predicates or crashes the check is reported before any generation: `POST /fail` with code `WORKER_INPUT_UNREADABLE`,
stage `claim`, `retryable: false` and the `worker_version` of the claim. The VPS refunds the attempt and never gives
this input to this build again; the third refusal in a day puts the job on HOLD. The fail is spooled and resent
unchanged like every other one; claims are not paused, other jobs go on; Telegram gets its own message. A claim answer
whose input is outside the schema is still reported when its lease envelope (lease, input hash, job id) is valid;
when it is not, nothing is invented and the claim ends as a transport error. `KEV_CVE_MISMATCH` and
`EVIDENCE_INSUFFICIENT` are refusals of a readable input and keep their codes. The section below still holds for older
protocols and for local models that cannot run.

## Claim-stage refusal = infrastructure fault (hold + claim pause)

Owner 20.12 (#236): a job the worker cannot read by its own schema or contract (`LOCAL_SCHEMA_FAILED` at claim) or
cannot run with its local models (`MODEL_UNAVAILABLE`: another model file than the job allows) is not an article problem. (An
Ollama that only does not answer right after the claim is waited for up to 48 seconds; then the job is held too, but claims go
on.) The worker sends
**no fail** (a fail puts the job into needs_human_review): the claim outcome becomes a hold, the n8n fail step ends
with `route: system_error, disposition: not_sent`, the heartbeat stops and the lease expires, so the VPS gives the job
back to the queue (counting one expired attempt; a worker cannot refund an attempt in contract 2.5). At the same time
`<data_dir>/claim-pause.json` is written and every later claim answers `no_job` / `claims_paused` until
`python -m c2worker claims resume --config <config>` (after the cause is fixed); `claims status` shows the pause.
Telegram: "⏸ Задание #N не взято в работу ...". A content refusal at claim (`KEV_CVE_MISMATCH`) stays an ordinary fail.
The VPS side (a fail code that releases the lease without an attempt and without human review) is Codex's part.

Every claimed job is also kept in the private journal (`<t>-<job>-a<n>-c0-job.bin`, DPAPI, 30 days, lease token
removed) for offline analysis; the step record is replaced by the next claim. The journal retention now covers every
stage (scenario and repair records were never deleted before).

**Contract self-check at serve start** (owner 21.12, `c2worker/selfcheck.py`). After the first /status (whose version
tuple — protocol, facts policy, document / context / caps revision, context release — transport already checks and serve
now prints), serve checks offline, before any claim: the pinned contract loads; the source policy the job schema pins
(`domain_policy_revision`, 2.5: `/4` and `/5`) are the registry the worker checks origins against or an older one it still reads; the story
release the job schema pins equals the worker's; the contract example job passes the worker's own claim check and the
example result passes the document check. The 20.12 bug (2.5 worker on the 2.4 registry) fails it as `SOURCE_POLICY`;
the contract example alone did not catch it. Failure: `claim-pause.json` with reason `SELF_CHECK:<code>`, Telegram
"⏸ Воркер не берёт задания: самопроверка контракта ...", serve stays up for /status, nothing is claimed. The next serve
start that passes removes a self-check pause; a claim-hold pause stays until `claims resume`.

## Connecting to the VPS (owner steps, not done)

1. Operator provisions on the VPS: worker id, key id (UUID), 256-bit token verifier (90-day expiry), the separate worker-only
   Basic account limited to the five v2 paths, and the allowlist with the actual digests:
   `gemma4:31b sha256:17ba34c06c801ba22f6047bab21ced9429c6d43e0e42ecf339b0f3e5a61e8d97`,
   `qwen3.8:27b sha256:aaee06c39dcf2437cde036998d960e1fc1494b8191be7cc9657d01e509097813`.
2. On this PC (values are typed at the hidden prompt, never on the command line):
   `cmdkey /generic:cyberdat-c2/worker-token /user:<worker id> /pass` and
   `cmdkey /generic:cyberdat-c2/staging-worker-basic /user:<basic user> /pass`.
3. Copy `config.example.json` to `%LOCALAPPDATA%\CyberDat\content-c2\config.json`; fill in worker id and key id only.
   For the n8n step mode also run `python -X utf8 -m c2worker step-secret --config <config>` (see `n8n/README.md`).
4. `py -V:3.13 -m venv %USERPROFILE%\.cyberdat-c2-venv` and `pip install -r requirements.txt` (Python 3.13 is required).
5. `python -X utf8 -m c2worker check --config <config>` must print PASS (vault entries present, Ollama loopback only, ACL).
   `check --config <config> --status` adds one TLS handshake and one `/status` call (no claim): it proves TLS, the Basic
   account and the worker token; a 401 points at the Basic entry, a 403 at the worker token / key id.
6. Only after the VPS side is installed and the pilot is approved: `python -X utf8 -m c2worker run --config <config>`.

`run` and `serve` start only when every socket on port 11434 is `127.0.0.1:11434`. A socket on any other address
blocks at once (`Ollama is reachable beyond 127.0.0.1: <addresses>`). When nothing listens yet (a logon task started
before the Ollama app from the Startup folder), they wait up to 300 s and then block with `Ollama is not running`.
`serve` then loads the main model (gemma4:31b, keep_alive 30m, the fallback unloaded) before it opens the step port;
the claim step loads it again when it has left video memory, and takes no job until it is there (`MODEL_WARMING`).
A model call waits for the first answer within its whole budget (a cold load sends nothing); afterwards a gap of 30 s
between two stream chunks ends the call.
Keep `OLLAMA_HOST=127.0.0.1:11434` in the user environment and the Ollama app setting "Expose Ollama to the network"
off.

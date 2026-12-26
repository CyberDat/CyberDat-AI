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
| `c2worker/story_contract.py`, `story_input.py`, `story_check.py`, `story.py` | protocol 2.4 / document 5 (release c2-story-20261214.5, contract d331fae8, VPS 775ae222): the contract files and its reference validator, the worker's copy of the VPS story_support derivation (parity on both examples; the NVD vector-version defect detected), the 2.4 job / result checks, and the story pipeline (hook -> what_it_is -> what_happened -> how_attack_works -> what_this_means -> what_to_do -> unknowns; c2-prompts/3; placeholders only; model scenario with template fallback after two failed repairs; plan / draft / scenario / verify + at most 2 repair calls; last step drops failing sentences only) |
| `c2worker/worker.py` | status/claim loop, heartbeat thread (45 s), pause/drain, spool replay, failure handling; job phases (begin, check, generate, local checks, finish) shared by both modes |
| `c2worker/telegram.py` | outbound-only Telegram Bot API (sendMessage; one getUpdates for the chat id); token from the vault, never logged |
| `c2worker/stepapi.py` | step mode for n8n: local HTTP API on 127.0.0.1 (status, claim, generate, verify, submit, fail, illustrate, notify) over the same phases; state in the spool |
| `c2worker/realistic.py`, `c2worker/theme-map.json` | scene planner realistic-v3-tech (default since 19.12, `plan_scenes`; owner: only real technology, no symbolic objects or metaphors): one Gemma call names the system type (web_cms, virtualization, email, cloud, network_device, vpn_firewall, os_endpoint, iot, ai) and writes one 60-100-word prompt per shot - wide (server room / data center), closeup (boards, ports, LEDs, routers, firewalls), workstation (empty IT / SOC desk, screens with consoles, logs, dashboards, for web/CMS an admin panel and code, glyphs without readable text), cabinet (network / server cabinet); doors, windows, keys, locks, gates, helmets, building sites, scaffolding and people are refused by code (`SYMBOLIC`, people words) and rewritten (max 2); missing shots come from `tech_scenes` in `theme-map.json` (4 reference prompts per type). FLUX prompt = scene + per-shot framing right after it (`FRAMING`: the equipment begins right of the centre, the whole left half is dark wall / floor / haze; the workstation has one or two monitors) + one light source + plate space (left two fifths dark) + STYLE.md section 1 palette made photo-real (teal and magenta light, amber accents, smoke haze, crisp focus) + screens rule + no people + no marks. The older v2 planner below stays in the code: style realistic-v2 (STYLE.md section 9): the product type (context key, else product name; ai_news -> ai) selects 6-8 real settings from `theme-map.json` (data: web_cms, cloud, virtualization, email, vpn_firewall, network_device, os_endpoint, ai); settings of the last three articles are not offered (encrypted local history); Gemma reads the whole document + key facts and writes 4 scenes place / product / metaphor / person with the setting chosen from that list (at least 3 different), person only for incident / campaign / research topics, never for a product CVE, 25-45 words (example in the system prompt), main object first, checked by code and rewritten by Gemma (max 2) before any picture; FLUX prompt = scene + one light source + (ai_news: violet #B49CFF) + plate space on the left + editorial thriller-still words + people rule + no logos / brand names / readable text / numbers / signage; no montage; after drawing the left 45 % is measured (brightness, bright objects, edges) and a busy frame is drawn once more with another seed |
| `c2worker/illustrate.py` | drawing for both looks (config `illustrations.style` = realistic \| cyberpunk); cyberpunk: Gemma writes 3-4 scenes (private label, FLUX subject, alt from c2-alt/1, screens flag; digits, quotes, CVE ids and names refused -> STYLE.md fallbacks), STYLE.md prefix (cyber or ai_news palette, chroma-key sentence for screens), Gemma unloaded -> ComfyUI -> Gemma warmed again |
| `c2worker/comfy.py` | ComfyUI client, 127.0.0.1 only, no proxy: FLUX 3 Image Klein graph (STYLE.md section 2), starts the portable install with `--listen 127.0.0.1` and stops only its own process |
| `c2worker/montage.py` | screens per STYLE.md section 3: chroma-key panels found, at most 4, harmless code-rendered demo screens rotated per article (nmap, Wireshark packet list, Metasploit banner and help only, Kali uname / ls, nginx access-log tail, htop; a deck seeded by the article seed, no repeat until all six are used; only 198.51.100.x / 203.0.113.x, no logos, no real hosts), glass finish; unreliable panels (hidden corners) become dark panels, a green patch inside an already filled screen is not a second screen; no green left |
| `c2worker/images.py` | letterbox bars trimmed, export hero 1600x900 + social 1200x630 (WEBP, metadata-free) and `check()` mirroring the reference (signature, structural chunks only, single frame, hash, size, lossless re-encode within the negotiated profile cap: 1.5 MiB for /1, 2 MiB for /2) |
| `c2worker/illustrations.py` | upload step: prepare -> PUT (sha256, token header) -> commit -> status; token rotation by idempotent re-prepare, new batch (max 3) on expiry / slot conflict from the same local files; never selects or approves |
| `c2worker/writer.py`, `writer_model.py`, `writer_page.py`, `pagefacts.py`, `writer.txt` | the writer of document 8: briefing, drafts, check, parts told anew; the talk with the model; the shape of the page; facts by code; all its prompts |
| `c2worker/storage.py`, `vault.py` | owner-only ACL, DPAPI-encrypted spool (requests, the held job, answers of the model) and 30-day journal, Windows Credential Manager (read only) |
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
  - 2.4: the refused fact paragraph loses the sentences that carry a bound fact (`story.vps_trim`; never the hook,
    an explainer or the scenario), its source markers stay, the facts are bound again.
  The document must pass the full local check again; then `validate` runs again. At most 2 repairs, then an ordinary
  fail (`LOCAL_FACT_CHECK_FAILED`, stage `vps_precheck`), no complete.
- No content verdict (`SYSTEM_ERROR`, 404, 5xx, rate limit, unreachable): `validate` is called up to 3 times (5 s and
  15 s apart; `SYSTEM_ERROR` is not repeated). Still none: `verify` answers verdict `HOLD`, code
  `VPS_VALIDATE_UNAVAILABLE`. n8n takes the fail branch, and `fail` with that code sends **nothing** to the VPS: no
  complete without a verdict, and no fail that would send a good article to human review. The heartbeat stops and the
  lease expires; the VPS counts it as an expired attempt and offers the job again (a worker cannot refund an attempt).
  Telegram: «Задание #N не отправлено: пробная проверка VPS недоступна (…)».
- `complete` refused with 422 after a passing validate: the sent result is kept in `<data>/rejected` the same way.

Pilot 5 finding (VPS f8a07a54 vs contract d331fae8): the PHP validator requires that the ledger location of every
bound name lies in a fragment cited by the same field; the Python reference checks that for identifiers only. The
worker now prefers such a location when the ledger has one (`story.fact_bindings`); `story.uncited_name_locations`
lists the bindings that still break the PHP rule (diagnostics).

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
| `CyberDat Ollama` | Windows start, no sign-in | `ops/ollama-serve.cmd`: `ollama serve` with the settings the tray app used (127.0.0.1, context 8192, Vulkan on), log `%LOCALAPPDATA%\Ollama\server.log`; restarted on a crash (3 x 1 min) |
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

## Protocol 2.4 / document 5 ("story", config `protocol`)

`"protocol": "2.4"` (default `"2.3"`) switches the whole worker to protocol 2.4: status / claim / heartbeat / complete /
fail / validate bodies `.../2.4`, capabilities c2-facts/11 + document 5, the status tuple of 2.4, schemas `v2.4`, and
jobs with `allowed_format = news_story` are generated by `story.StoryPipeline`. One profile per process; 2.3 stays the
default until the owner switches.

* The job is refused before any model call when the frozen `story_support` differs from the worker's own derivation
  (`INPUT_CHANGED`), when admission is not `article`, or when a required section has no unit that passes the
  contract's citation filter (`LOCAL_FACT_CHECK_FAILED`, no calls).
* The model writes prose only. Digits, versions, dates and CVE ids never appear in prose; the model writes the frozen
  placeholders `{{cve}}`, `{{kev_date}}`, `{{cvss}}`, `{{cwe}}`, `{{fixed_versions}}`, `{{affected_table}}` that the unit's
  source may carry, and the VPS renders the values from `story_support.facts`.
* Release .3 outline: `how_attack_works` from `story_support.mechanism_origins` (vendor / CERT / researcher passages
  that pass the derivation mechanism test); `unknowns` from the saved `story_support.omissions` of empty facts (the
  text names the omission topic, no citation filter; `SUPPORT_UNKNOWN`); `what_to_do` one paragraph per vendor
  instruction sentence - the fixed releases first (`{{fixed_versions}}`, required: `FIX_VERSIONS_MISSING`), the version
  table last, the concrete details of each step kept (`STYLE_VAGUE_ACTION`: scripts, files, logs, accounts, addresses,
  passwords, guides; no "a hook must be run").
* Length (release .4): 450-900 words (`STORY_LENGTH`), aim 450-750; the worker aims at about 600 and never asks for
  filler.
* Release .4: the hook and the cover hook name the complete product ("Drupal" also for Drupal core; otherwise
  `STYLE_HEADLINE`; an unusable cover hook falls back to the product and its attack type). Frozen identifiers
  (`SA-CORE-YYYY-NNN`, `VATES-SA-YYYY-NNN`, "user 1"; regenerated by `story_input.identifiers` and compared with the
  frozen ledger, `INPUT_CHANGED`) may stand in fact paragraphs: masked for the numeric / atom scans and bound to their
  location when the paragraph cites the proving fragment. A Xen Orchestra "before A (stable) and B (latest)" row is two
  rows. "vendor" no longer marks a name.
* Scenario call (release .4): plan -> draft -> **scenario** -> verify. The draft writes no scenario; a separate short
  call ("tell a short realistic story, 6-7 sentences, second person", at most one "You check..." sentence) gets only
  the attack type, the system type, the mapped effect phrases and two or three key facts, with the owner's drupal-v2
  scenario (cleaned of unmapped consequences) as the example. The call uses the job's parameters (the contract requires
  the same parameters for every call, so temperature stays 0.3). It is recorded once as stage / role `scenario`; once
  the primary model made it, a later primary failure ends the job retryably (no fallback: the contract accepts a
  scenario call only as the accepted model's successful call).
* Owner review before pilot 5 (same release .4):
  * With a version table, code writes the first `what_to_do` step: the first `UPDATE_STEPS` wording that the contract
    citation accepts on the advisory's version passage, e.g. "Install the latest version (see the table below)". The
    last paragraph is the bare `{{affected_table}}`. The model neither drafts nor rewrites these two paragraphs, no
    prose names a version, and a vendor step that only says "apply the fixed release" is folded into the code step.
  * A guide title is written as the source writes it, in double quotation marks, e.g. "Your Drupal site got hacked.
    Now what?". Typography restores a lower-case retelling, and `STYLE_GUIDE_TITLE` is sent to repair but never blocks.
    The capital "Your" is read by the contract scanner as a name, so it goes out as an `UNKNOWN_NAME` warning accepted
    by the contract's warning predicate. This happens even without `soft_unknown_names`.
  * Copying (`SOURCE_COPIED`): fact-ledger names, entity names, the product, common terms, approved terms and
    `TECH_TERMS` keep a run going but count as no word. Copied sentences are returned as written, placeholders
    included, so the local trim can drop them.
  * Few facts: the mechanism grows (`StoryPlan.mechanism_words`). A second `how_attack_works` explainer is added: the
    first explains how the attacked part normally works, the second walks through the attack step by step from the
    frozen mechanism sentences and attack steps.
  * A scenario that passes the contract's scenario filter, as it would be submitted, is locked: verify, repair, the
    style checks and the local trim leave it alone. Only typography touches it: comma lists are joined with "and", and
    a sentence ending on "and." is cut. The scenario prompt lists safe words for the forbidden action roots (open ->
    unlocked, left unlocked).
  * The effect phrases are the plainest of the two wordings that each `scenario-policy` pattern accepts, e.g. "take
    over your site and adjust your site settings and see your site data". The contract accepts no other words for a
    consequence.
* Last polish before pilot 5 (prompts and typography only, no new checks):
  * The headline is short: the product plus the core of the news, at most 80 characters, e.g. "Xen Orchestra
    authentication bypass gives admin privilege". It must not copy the source sentence. The contract citation still
    needs half of its words from one source sentence, so the owner's freer wording ("... hands attackers admin
    control") fails on the real Xen advisory.
  * Fact paragraphs do not name the CVE id as the place of the flaw: typography rewrites "in {{cve}}" to
    "in Xen Orchestra ({{cve}})", but only when the contract citation still passes (`cve_location`).
  * The cover hook names the system as the thing taken over (site, server, hosts), never its users.
  * "nightmare" is no longer melodrama. Explicit excess (dread, horror, panic, a sinking heart, a cold sweat) still is.
* Release c2-story-20261214.5 (contract d331fae8, VPS 775ae222; c2-facts/12, c2-scenario/4):
  * The scenario call runs with temperature 0.7 (`SCENARIO_TEMPERATURE`) and records it on that call. Every other call
    and the top-level provenance keep the job parameters.
  * Consequences in the story's own words: for each chosen consequence the model picks one wording from
    `EFFECT_CHOICES`. Every wording is one of the verb + object combinations of the c2-scenario/4 patterns, and tests
    check each one. The contract still accepts no other words for a consequence.
  * "open" is allowed as a state ("the installer was left wide open") and is no longer swapped. "look through" and
    "browse" are now action roots, so they appear only inside a consequence wording.
  * Backup model: if the primary fails the verify call after the scenario call, the backup replays plan, draft,
    scenario and verify, and both attempts are kept in order. That uses all eight calls, so no repair is left. A
    failed scenario call cannot be recorded, so that job fails and may be retried.
  * Cited guide titles: the contract masks the opening "Your" / "First" of a title quoted verbatim from its source,
    so no `UNKNOWN_NAME` warning is sent for it. Any other quotation mark in a fact paragraph is `ACTIVE_CONTENT`, so
    typography drops it (`strip_quotes`). Only a Your / First title keeps its quotes.
* Scenario (`what_this_means`, release c2-story-20261214.2 onward): Gemma writes its own "Imagine you..." text from
  the mapped effect phrases of `scenario-policy.json` (the consequence is its own sentence of the story, any subject
  + "could" + the phrases); the opening comes from the news (the frozen attack steps), the reader's system type from
  the sources (website / virtualization / mail / cloud / server), and stock scenes (morning, laptop, coffee, inbox,
  email) are refused (`SCENARIO_STOCK_OPENING`); it is submitted as `provenance.scenario.path = model`. Only after
  two failed scenario repairs (two repair calls) does the contract composer text go out as `template_fallback`, with
  the codes and SHA256 of the rejected texts. `story_scenario` accepts only `"model"` (the default).
* `"soft_unknown_names": true` sends `warnings` in the contract format (`{field, word, rule: UNKNOWN_NAME, level}`):
  a new term is `warn`, a release / owner-approved term `known`; recognised entities (frozen names, the release entity
  list, company markers / suffixes, popular product aliases) stay blocking.
* Editorial checks of the worker: the hook names the product; a sentence of any fact field (hook and cover line
  included) that retells a source sentence with versions must not just delete the numbers (`VERSION_OMITTED`): where
  the unit allows `{{affected_table}}` / `{{fixed_versions}}` it carries the placeholder, everywhere else (hook, cover
  line, units without a version placeholder) it keeps the limit in words - "older builds", "builds before the fix",
  "unpatched versions" (owner 21.12 after live #237: a headline that reads as if every build were affected does not
  pass; d394ec8 had limited the rule to what_to_do and is superseded). A copy behind a `VERSION_OMITTED` is shown to the
  repair too (one finding per field hid it in #237). Typography of the headline and the cover line: a capitalised word
  right in front of the product ("Older Xen Orchestra builds", "Exposed Xen Orchestra console" - contract UNKNOWN_NAME)
  becomes "Older builds of Xen Orchestra" / "Exposed console of Xen Orchestra"; the cover line may drop the product
  ("Older builds let attackers control hosts") to stay within 60 characters with its marker; the noun comes from the
  model's text or the versioned source sentence, never invented. If the last repair leaves a failing hook or cover line,
  the most recent earlier version the model wrote in this run that passes every check is restored (diagnostics
  `headline_restored`). The hook length check counts its source marker (110 with it). For a versioned hook unit the
  repair gets one checked example each for the hook ("Older versions of <product> could allow ... to ...", the source
  verb kept for the citation) and for the cover line (product-free, within 60 characters with the marker). Real #236 /
  #237 runs (21.12): the cover line keeps parentheses ("Email Security Gateway (ESG)"); in fact paragraphs
  "Upgrade <product> ..." (the contract reads "Upgrade MiCollab" as one unknown name) becomes "Upgrade your
  <product> <noun|to> ..." and "Upgrade <product> and earlier [versions]" is rebuilt as "Upgrade earlier <product>
  versions" (never "your <product> and earlier"; another tail is left to the repair), each variant also passing the
  citation, and a sentence after a closing `{{placeholder}}` moves in front of it - both only when the paragraph
  fails `UNKNOWN_NAME` and the variant passes; repair hints name both, and release names such as HF1 in what_to_do
  become "the hotfix" / "the fixed release". Exact repeated sentences are
  removed; one
  paragraph per distinct source passage. Since the owner's review of drupal-v3 (each: repair first, then the offending
  sentences are dropped locally, nothing is added):
  * `UNSUPPORTED_TECHNICAL_DETAIL`: every explainer (since the review of xen-v4) may name protocols, commands, tables,
    files, flags, passwords, keys, signatures, disks, tools, counts or speeds only when a source uses the word;
    otherwise the section gets shorter. `what_it_is` has at most two paragraphs; the mechanism explainer may not
    explain the component again (`STYLE_REPEATED_EXPLANATION`).
  * The cover hook is cut at whole phrases only (no repeated word, no trailing article / preposition / auxiliary);
    an unusable hook falls back to the product and its attack type ("Xen Orchestra login bypass").
  * `UNKNOWN_RESTATES_FACT`: an unknown that turns a fact a source states into a question is dropped whole.
  * `SOURCE_COPIED` (nine or more words in a row from the source; one short quotation in quotation marks is allowed),
    `DANGLING_REFERENCE` ("following that advisory" without saying what it was).
  * Retelling a fact sentence (before the real-flow week): the draft and both repair hints carry one rule with both
    limits (`RETELL`: at least half of the words from ONE source sentence, never nine in a row, never two source
    sentences joined, one short quotation per story). The repair details name, per sentence, the source sentence it
    retells and either the copied run or the words that source does not use. A sentence still copied after the repairs
    is dropped by the local trim (up to 8 passes, one finding per field each).
  * Scenario: `SCENARIO_PATCH_SENTENCE` (stock "could depend on / could remain unclear" sentences),
    `SCENARIO_MELODRAMA`, `SCENARIO_BARE_EXPLOITED` ("attackers are already exploiting it" outside the story); these
    never count as failed scenario repairs for the template fallback; the scenario ends with a full stop.
  * `STYLE_FILLER` (claims without a fact, e.g. "many governments rely on it"), `STYLE_PRODUCT_NAME` (an explainer
    that calls the product by a frozen name readers do not use, e.g. "Core" for Drupal core: the contract lets
    explainers name only `story_support.product`, so they describe it in plain words), `TABLE_OUTSIDE_ACTIONS` (the
    version table only in what_to_do; its sentence goes last in the paragraph, with no full stop after it).
* Release c2-story-validation-20261218.8 (contract c50c5078, VPS 483dfa9e): the worker writes `document.cover_line`,
  the short line the VPS compositor puts on the cover, e.g. "Exposed installer lets attackers take over sites".
  * It is a fact field like the hook: it retells the hook's source sentence (half of its words from that sentence),
    carries its own source marker, attribution and fact bindings at `/cover_line`, and passes every hook check
    (prose, atoms, citation, `{{affected_table}}` forbidden). The product name is optional.
  * At most 60 code points with the marker and after rendering, one line, no ellipsis, no `<` / `>`. The model is
    asked for at most 54 characters (`COVER_LINE_ASK`), with a made-up example about another product
    (`COVER_LINE_EXAMPLE`, "Hidden debug page lets outsiders reset printers"): the first prompt used the
    Drupal line and the model copied it word for word. A longer or broken line is `COVER_LINE_LENGTH` /
    `COVER_LINE_TEXT` and goes to repair; the worker never cuts it, and a line still too long after the repairs
    fails the job like any other field.
  * It does not count towards the article length. `diagnostics.cover_line` shows the visible line.
  * Found in the offline run: a description paragraph that retells "... are already protected from known attack
    vectors" passed the field checks but failed the contract's `field_evidence` rule (the `already ... attack`
    pattern needs the exploitation claim). The worker now runs that rule per field (`EXPLOITATION_WORDING`): repair
    first, then only that sentence is dropped locally; the vendor's own "exploited in the wild" sentence stays.
* Release c2-story-validation-20261219.9 (contract f1b5743d, VPS bb8d49ab; automatic assessment c2-auto-import/1 is
  server-only, the wire is unchanged):
  * `scope.target.cve` may be null for a non-CVE topic. The worker then binds no vendor bulletin id, collects no CVE
    origins (as the VPS story-input.php); the worker-local KEV guard refuses a CISA KEV source (`KEV_CVE_MISMATCH`).
  * Auto-assessed marker for the owner only: the VPS scopes an automatic job's evidence as `source_reported`, a manual
    plan's as `human_reviewed`. A job with no `human_reviewed` fragment outside CyberDat context gets the line
    "Оценка темы: автоматическая" in the draft-ready Telegram message, `assessment` in the claim answer and an
    auto-assessed count in `stats --day` and the evening summary. Never used for any decision.
* `"wake_status": true` (default false) adds `wake: {enabled}` to every `/status` (WAKE-WATCH c2-wake/1, 2.3 and 2.4)
  from the state of the task "CyberDat C2 wake", and `c2worker wake enable|disable` then sends one `/status` through
  `serve`. Switch it on only with a VPS that has release .2 (0ae0f88d or later): an older VPS refuses the field.
* Calls: plan, draft, scenario, verify, then at most 2 `repair` calls (role `repair`), all in the provenance. If a field still
  fails, code may only drop that field's failing sentences (`diagnostics.local_trims`). The result is submitted only
  after the contract's own full-document validator and provenance rule pass.


## How the attack works, as cards (owner 26.12)

`cards.py`, `cards_prompt.txt`, `cards_investigation_prompt.txt`. The story is finished before this step starts; its main prompt, its
length and its fact checks are unchanged. One small call, the last of the job (stage `repair`, scope `/how_attack_works`), cuts the
paragraph on the attack into steps and writes one line for "what the software does wrong" and one for "what the attacker gains".

* Three or four separate steps that stand in FACTS: `how_attack_works` is that many items with a `title`, the last one is the gain.
  What only the paragraph says (a condition) stays behind them as text.
* Fewer: the paragraph stays, `attack_result` holds the one line for the red box. No gain in FACTS: the paragraph alone.
* Every sentence passes the checks of the section (`explained`) and those of the worker (`fine`): a step of an attacker rests on
  a fact, "could" stays, also in the title, "their own code" only where a source says code. What fails is not used.
* `flaw_line` and `attack_result` also feed "In 30 seconds" of the page. They do not count for the length.
* No room for the call, a timeout or a bad answer: the article goes out as it was.
* An investigation keeps its sentences word for word: the model only says where a card begins and gives it a title.
  `in_short` holds up to three phrases the second look has already read.

## The writer / document 8 (config `"story_writer": "simple"`, protocol 2.5)

One way for a vulnerability and for an investigation; only the source differs. Only the local model and code, nothing else.
`c2worker/writer.py` is the way from the job to the page, `writer_model.py` the talk with the model, `writer_page.py` the shape of
the page, `pagefacts.py` the facts made by code, `writer.txt` holds every prompt (frozen, a test holds the SHA-256).

1. **Facts by code** (`pagefacts.py`): the update for every branch, what the vendor wants on top, versions without a fix, the
   deadline of CISA, whom to ask when there is no fix, and the vendor's own words on who is affected. They go onto the page as
   they are and to the writer as `CHECKED`. No model is asked for them.
2. **Briefing**: before the first word the model answers what a good reporter asks: how far did it go, whom does it concern, what
   makes one look up, and *where would a hurried colleague get it wrong*. The last one is worth most: on known records it names
   nearly every condition and every mix-up that earlier writers got wrong. The writer hears the answers as facts it has to keep to.
   What the check takes for wrong is left out. The model also names six people whose day the thing touches; code takes those the
   last pages did not have, and nobody whose job is computers.
3. **Drafts**: the whole page in one breath, after two finished pages of invented stories that show how it is told. Three times,
   each time with another person in the scene.
4. **Check**: a yes/no question holds every sentence against the source, in a session of its own that does not know who wrote it
   but has the briefing beside the sentence; the probability of the first word is the answer. A version number counts as a doubt:
   who is affected by version is told by the table alone, which code makes. Code remarks what a reader notices first: a headline
   without its product, a story that opens like a bulletin or like the last ones, a sentence that says again what another one
   says, a text too long for its place. Every part of the page comes from the draft where the least was found.
5. **Careful**: the writer hears what was found and what the source says instead, and tells those parts anew as a whole, so that
   one sentence still follows from the other. A new part is taken only when the check finds less in it. Twice, and a third time
   for a grave doubt. What is doubted after that is a mark `UNSURE` with the words of the source beside it.
6. **Code** compares five things with the source (`v2.5/page_reference.py`, data in `page-checks.json`): numbers, versions, dates,
   names, text taken over word for word. A sentence with an invented one goes, the headline stays and is marked.

* About two minutes for a page (some 170 short answers); `total_generation_seconds` of the job is the limit.
* Marks for the editor of the site (`document.marks`): `UNSURE`, `REMOVED`, `COPIED`, `QUOTE`, `LONG`, `NO_ATTACK`, `SHORT_ON_FACTS`
  (under 300 words), `LONG_SOURCE`, and the five things in a headline. Nothing is cut, no draft is thrown away.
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

## Protocol 2.5 / document 6 (bulletin groups, config `"protocol": "2.5"`)

Contract `feat/writer-final` @ 9dc549f (release `c2-bulletin-identity-20261226.13`; the wire is unchanged since 0f575e1; files `schemas/content-agent-c2/v2.5/`,
pinned in `contract-pin.json`). One vendor bulletin, one product, 1-8 CVEs, one article.

* Wire: every body `.../2.5`, capabilities `protocols ["2.5"]`, `c2-facts/14`, document 6. One protocol per process:
  a 2.5 worker never claims a 2.4 job and an old 2.4 worker never claims a 2.5 job (profile `no_worker_downgrade`).
  Keep `"protocol": "2.4"` until the VPS serves 2.5; a 2.5 worker against a 2.4-only VPS is refused at `/status`.
* Job check (`story_check.validate_job25`): v2.5 job schema, then the contract's group predicates
  (`group_reference.validate_group`: `UNSUPPORTED_PROTOCOL`, `TARGET_MISMATCH`, `SOURCE_ORIGIN_INVALID`), then the
  2.4 story checks on the contract's legacy view. Anything else (for example a 2.4 job) is `INVALID_SCHEMA`, never a
  crash, and is reported as `WORKER_INPUT_UNREADABLE` (next section).
* Claim (contract 0f575e1): `worker_version` = the build that runs (`c2worker/build.py`: the commit SHA; with
  uncommitted worker or contract files `<sha>.d<hash>`; without git `src-<hash>`; computed once per process) and
  `capabilities.extensions: ["group_cve_facts"]`. Only protocol 2.5 and only the claim carry them.
* Per-CVE facts (`c2worker/cvefacts.py`, GROUP-CVE-FACTS.md): `brief.per_cve_facts` / `brief.group_headline_facts` are
  used where the VPS has a value; `null` means it found none, and that one value is read from the evidence as before; a
  job without the two fields works as before. `cwe` decides the vulnerability type of a CVE; `cvss` whether the frozen
  score may be shown; `kev` which catalogue record the exploitation
  paragraph retells (one of a CVE the VPS confirms as listed); one `fixed_version` for all CVEs changes the group prompt rule; the records must match
  `covered_cves` in order (`TARGET_MISMATCH`). `version_scope` decides the version limit of the hook and the cover line:
  a headline without it is `VERSION_OMITTED` whatever sentence it retells. The contract refuses every dotted version
  in prose (`VERSION_IN_PROSE`), so the literal ("10.3 (10.3.0.18) and earlier") cannot be written there: an open scope
  ("... and earlier", "before ...") reads "older versions of <product>", a closed branch ("9.4.x") "affected versions
  of <product>" (never "older"). The literal rows appear in the version table the server renders.
* Document: `covered_cves` is copied by code from `brief.covered_cves` (sorted, primary first). The local result check
  refuses a missing, extra, reordered or duplicated CVE (`TARGET_MISMATCH`) before the contract validator and the
  VPS presubmit run.
* Prose: the 2.4 rules stand. No CVE ids, versions or numbers in model text: the server renders the CVE list, the
  vendor rows (component, vulnerable, fixed: one row per channel, never merged) and keyed metrics from
  `story_support`. The contract also refuses a count in the hook or cover line ("7 vulnerabilities" =
  `NUMERIC_IN_PROSE`), so the group prompt rule asks for the product and "the vulnerabilities" in words.
* Vulnerability types (owner review of #236, 22.12: every CVE was told as command injection although the CWEs were
  426, 89, 78, 798, 1188). `c2worker/vulntypes.py` maps each CVE to the CWE of its own NVD / KEV record
  (cve_metadata) and each CWE to a type (table of common CWEs; others are not judged). Plan: `{{cve}}` (the server
  renders the primary CVE) only in a paragraph whose unit is about the primary CVE - never in a paragraph about
  another CVE of the group (the #236 mechanism paragraphs about CWE-78 CVEs carried it and so read "command injection
  (<the CWE-89 CVE>)"); how_attack_works takes the frozen mechanism passages grouped by type (one paragraph per type,
  at most two), leaving out a passage whose own wording names another type than its CVE's CWE (the advisory called a
  CWE-1188 CVE "command injection"); what_happened gets one description paragraph from the CVE's own NVD / KEV
  record for every type no description tells yet (primary first, at most three). Each unit shows the model its
  `vulnerability_type`; the group rule asks for every flaw by its own type and no type in sentences about all of them.
  Single-CVE stories keep their plan and prompt.
* Integrity checks of the worker (every story; repaired by the model, then the offending sentences are dropped
  locally): `VULN_TYPE_MISMATCH` (a type phrase the CWE of the field's CVEs - its unit's, and the primary's with
  `{{cve}}` - does not have; explainers and the scenario may use any type of the group), `VULN_TYPE_MERGED` (group:
  "all / these ... flaws" with a type where the field speaks for several types), `TEXT_TRUNCATED` (a paragraph that
  does not end with . ! ? - "particularly a'"; a colon before a closing placeholder is complete),
  `PARAGRAPH_REPEATED` (half or more of a paragraph's sentences repeat an earlier paragraph, word for word or with
  80 % word overlap; a wholly repeated fact paragraph is removed), `SECTION_NO_ANTECEDENT` (the first sentence of the
  hook or of a section starts with "this / it / they ..." or "the flaw / issue ..." before any flaw was named).
* Local repairs (owner 23.12; every story, 2.4 and 2.5). The contract allows two repair calls and no model call after
  them (`REPAIR_LIMIT`), so a unit cannot be asked a third time; the worker repairs the two most frequent findings
  itself at every assembly, from the evidence and the model's own sentence:
  `VERSION_OMITTED` - the hook gets the scoped headline (`scoped_hook`: "Older builds of <product> ..."), the cover line
  the scoped headline without the product or `scoped_line`, a what_happened / how_attack_works sentence "Older builds of
  <product> ...", "... in older builds" or "In older builds, ..." (the noun of the unit's versioned source sentence;
  what_to_do is left to the model); `SOURCE_COPIED` - the copied run broken by word order and small words only ("the
  privileges of the web service" -> "the web service's privileges", "A, B, and C" -> "C, B, and A", "could allow an
  attacker to" -> "could let an attacker", "due to" -> "because of", "execute" -> "run", a serial-comma list after a
  modal / "attacker to" / "allowing" reversed); `CITATION_UNSUPPORTED` in a fact paragraph (the other side of the
  copy rule) - the model's synonym back to the source's word, only where the unit's source has it ("run" -> "execute",
  "rights" -> "privileges", "could let X" -> "could allow X to"), then the version limit if the sentence needs one; a
  long headline drops "unauthenticated / remote / arbitrary" before "Older builds of" is put in front. A candidate must pass the rule
  and the field's contract citation and atoms, and is kept only when the field loses the finding (or has fewer failing
  sentences, which the trim then drops) and no other finding appears. Listed in `diagnostics.local_fixes`. No rule is
  relaxed. The trim never drops the last sentence that names a group paragraph's vulnerability type: the type sentence
  in the words of the unit's source ("MiCollab has an SQL injection vulnerability."; "Older versions of ..." only when
  that source limits versions) goes in front, or the finding stays. Length: the background explainers are sized on
  0.6 of the fact paragraphs' source words (`RETELL_SHARE`; a retelling has about that share), so a story with few
  facts (#237) asks for longer explainers; the few-facts mode and the mechanism size are unchanged.
* A sentence that points back ("They do this by ...", "This lets ...", "By stopping these threats ...") is never left
  without the sentence before it (owner 23.12, live #237). When a trim drops that one, the pointing words are replaced
  by what they stood for ("Attackers can ...", "The flaw lets ...") if the result passes the field's own checks,
  otherwise both sentences go. `SECTION_NO_ANTECEDENT` is repaired the same way at every assembly. It also covers a what_happened that
  opens on the exploitation of a flaw nobody told yet ("If the exploit succeeds, ..."): one sentence from the hook's
  source sentence (who can do what in which versions) goes in front. When no sentence of that first paragraph survives,
  an earlier version from the same run or that one sentence takes its place (`diagnostics.description_restored`). A later group paragraph that opens so gets its own type sentence in
  front (`diagnostics.flaw_named`). A hook that still fails after the repairs and has no passing earlier version is
  replaced by a headline in the words of its source sentence (`diagnostics.headline_restored`).
* `STORY_LENGTH` below the minimum after the trims (owner 23.12, live #237: asked to correct one sentence, the model
  returned a fragment of the paragraph). The repair now asks for the complete paragraph, the draft names the words the
  explainer check refuses, and "scans" / "the system shell" become "checks" / "the operating system" where no source
  uses them. When the length is the only finding left, the worker takes back the model's own earlier versions of an
  explainer from the same run (draft, verify, repair): first a longer version without its refused sentences, then a
  removed background paragraph, then single sentences at the place they had. Every check runs on the result
  (`diagnostics.length_restored`); the worker writes no text of its own.
* `HEADLINE_NO_VERB` (owner 23.12: "Older builds of Email Security Gateway (ESG) remote command execution flaw"
  passed): the hook and the cover line need a verb - an auxiliary or modal, a headline verb, or a word that is also a
  noun ("bypass", "access", "control", "leak" ...) only finite ("bypasses") or bare between a plural subject and its
  object ("consoles leak passwords"); "authentication bypass" and "remote access flaw" are no verb, and "allow execute
  commands" is no sentence (nobody acts). Repaired locally
  like VERSION_OMITTED from the headline's own words ("<subject> <thing> flaw" -> "<subject> has a <thing> flaw" /
  "<subject> allows <thing>"), else the scoped headline / cover line of the hook sentence; otherwise the repair call
  gets the hint and an example.
* The vendor (owner 24.12: #237 is about Barracuda, its headline said only "Email Security Gateway (ESG)";
  `vendorname.py`). The full name is `scope.target.vendor` + the product ("Mitel MiCollab"); it is not doubled when the
  product names its vendor ("Drupal core", "Microsoft Exchange Server"), and a job without a vendor has none. A short vendor
  ("Barracuda" for "Barracuda Networks") is used only where a frozen source writes it in front of the product. The
  headline and the first mention in the text carry the full name, later mentions the product alone.
  `HEADLINE_NO_VENDOR` and `VENDOR_FIRST_MENTION` block; both are repaired locally at every assembly. A headline over
  100 characters loses qualifiers ("unauthenticated", "remote", "arbitrary", a trailing "through ..."), never the vendor.
  Which form is written is the contract's decision (its name check is run on each, `diagnostics.vendor_name`):
  1. "<vendor> <product>" - allowed when the ledger holds the whole name ("Mitel MiCollab");
  2. "Barracuda Networks' Email Security Gateway (ESG)" - the two frozen names kept apart, when it does not;
  3. no form when the ledger lacks the vendor too: nothing is demanded and `vendor_name.used` is null.

  A company name never goes out as an UNKNOWN_NAME warning (STORY-v4 excludes companies; the predicate alone would let
  "Barracuda" pass). The contract allows no vendor in an explainer (`EXPLAINER_FACT`), so what_it_is, which comes first,
  says "the affected system" and the first fact paragraph names the product in full. When the trims took that sentence,
  one from the hook's source goes in front (`diagnostics.flaw_named`). The last fallback of a headline names the frozen
  attack type where the source sentence speaks of it ("... allow remote command execution").

  What contract 0f575e1 refuses (Python and the VPS PHP d699415 agree) and Codex would have to change (the first
  arrives with the job and is used at once; the other two need a contract import):
  - "Barracuda Email Security Gateway (ESG)": `UNKNOWN_NAME`. The ledger freezes the literal "<vendor> <product>" only for
    the complete vendor string; it should also freeze "<leading words of the vendor> <product>" where an official source
    of the job writes exactly that (KEV and the vendor bulletin do), as a product name with its locations;
  - the headline without "(ESG)": `STYLE_HEADLINE` wants the complete product. AUTO-IDENTITY already treats a trailing
    acronym made of the product's initials as the same product; the headline rule should accept that form;
  - "Mitel MiCollab" in what_it_is: solved in rules /4 (the full product name is masked in every kind of text).
* Telegram draft message: `CVE (n): <every covered CVE>`.
* Source registry: 2.5 checks source origins against `c2-source-domains/5` (`identity/source-domains.json`, 78 official
  vendor bulletin entries). Jobs frozen under `/4` stay readable: every id and role of `/4` is still in `/5`. 2.4 keeps
  `c2-source-domains/2` (fix 9097d5d after live #236).
* Product family (24.12): `bulletin_group.product_family {literal, members}` when one bulletin of one vendor covers several
  products ("iOS and iPadOS"). The target product is the joint name; the group predicate wants every member named in the
  bulletin fragment. The article treats the joint name as one product.
* Story rules `c2-story-derivation/7` (24.12, `v2.5/story-rules.json`): a snapshot with `derivation_policy` freezes its
  description and action passages in `article_support`; no phrase list decides. `Contract.use(snapshot)` switches the rules
  per job, so older jobs keep `/1`. CISA KEV may carry the action (`fix`), `attack_details` is a new open question. A source
  with `cna_record` is the vendor's own record of the CVE Program (`identity/cna-owners.json`); any other CNA is refused.
* `how_to_check_support` may be empty: the article then gives no check instead of an invented one.
* The month and year that close the title of another advisory ("... Release: September 2026") are dropped from a
  what_to_do step, because prose may not carry a digit (`release_names`).

### One prompt, one story under `c2-story-derivation/7` (owner task of 25.12)

`story_prompt.txt` (the prompt), `usefulstory.py` (outline, facts, run), `storyrules.py` (sentence checks), `repeats.py` (earlier
articles). Jobs without `derivation_policy` keep the old pipeline in `story.py`.

* The model writes the whole story in one call: `headline`, `what_it_is`, `what_happened`, `how_attack_works`, `scene`. The prompt
  is the file; the code only puts in the product, `FACTS`, `MUST_SAY` and `ALREADY_USED`: the people and workplaces of the last
  twenty drafts, accepted or not, without "small" or "regional" (the model copied them), and how the last five explanations began.
  The parts are written in the order in which the prompt names them. At most 450 words without the data (a test counts them).
* `FACTS` are sentences of the official texts about this flaw, word for word (`fact_lines`): no sentences about the fix, nothing with
  names of functions, nothing written for the authors of the code. `MUST_SAY` are those with a condition of the attack
  (`must_say`): a setting, a role, a part of the product, a user who takes part, a default protection.
* Code writes the sentences the contract builds from frozen facts (`group_reference.code_lines`): the fix with the table, every step
  of the vendor as a quotation with its exact settings, conditions, chronology, the CISA deadline. In a bulletin with several
  exploited flaws the model tells the lead flaw, the others stand there in the words of CISA.
* Calls: `plan` (only the words on the picture and spare headlines), `draft` (the story), `verify` (a verdict for every sentence
  against the numbered facts, `JUDGE`; it writes nothing). When something is wrong, `repair` sends the same prompt again with the
  last version and the mistakes, and a second `repair` looks at the result: two rounds at most (contract `repairs.calls` 4). A part
  nobody objected to stays as it was. A sentence the word comparison refuses comes back with the words FACTS do not have
  (`not_in_facts`), never with the line of the bulletin beside it: that was an invitation to copy it.
* Then only local steps: the other versions of this run, a paragraph or a scene without its wrong sentences, the beginning of a
  sentence whose end says too much, the words of CISA for `what_happened`. More than 900 words: the story gives way, never a step of
  the vendor. No scene of 80 words that passes: the job fails.
* Fact checks: `DOUBTED` (the second look), `LEFT_OUT`, `CLAIM_UNSUPPORTED`, `HEDGE_DROPPED`, `CONDITION_DROPPED`, `ACCESS_CONTRADICTED`,
  `EXAGGERATED`, `SCENE_GUESS` ("nobody notices", "you would find a file"), `SCENE_SAFE_CLAIM`, `SCENE_PRECONDITION`, `NUMBER_WORD`, and
  `SCENE_CERTAIN` (a consequence told as if it had happened), `LIMIT_DROPPED` (code that runs only in a sandbox, or that lies on the
  server already), a foothold, a compromise, more rights or a crash without a source, and the contract's own. The contract also compares every sentence of the explanation about the attacker with the official texts.
  Its table of everyday words (`same_words`) lets plain words stand for the terms of a bulletin. Not about facts but kept:
  `BULLETIN_WORDS` (asked for, never a reason to refuse), `SCENE_SAME_PLACE`, `SAID_TWICE`, `SENTENCE_REPEATED`, `SOURCE_COPIED`, advice in the wrong place, names from the code.
* Fewer than 300 words (owner 25.12): `flags: ["SHORT_ON_FACTS"]`, no filling. Below 200 words the job fails.
* No article without "How the attack works" (MiCollab): when no version of that part has a sentence that can stay, the next round is
  asked to write it anew; if it stays empty, the job ends with `MECHANISM_MISSING`. The VPS gives it one more attempt, then a person
  sees the reason. The message about a refused name now says which word it is; "called" makes the check read what follows as a name.
* Repeats: `%LOCALAPPDATA%\CyberDat\content-c2\told-sentences.jsonl` holds hashes of the sentences of accepted results, the
  person, the workplace and the first words of the explanation of every draft, and the CVEs. A sentence of an article about another CVE is an error.

### Investigations of a publisher (`c2-investigation/2`, owner task of 25.12)

`investigation.py` (reading, facts, run), `investigation_prompt.txt` (the prompt above with another description of the parts). The
contract is INVESTIGATIONS.md; the checks are its reference `investigation_reference.py`, loaded as it is (`Contract.iref`).

* `plan`: one article tells one attack. The report as a whole first: what it is (a guide, an advert, research and overviews without a
  complete attack are refused, `NO_MAIN_ATTACK`) and which attacks it tells; then whose every sentence is; code takes the complete
  attack with the most sentences. Only these sentences go on: read in parts of about 700 words, every one found looked at again with
  its heading and what stands before it (`BIND`), the dates of this attack, the choice of the facts, the words on the picture. The
  model returns numbers, code copies the sentences. Too few facts: `INVESTIGATION_FACTS_MISSING`. The first line names the publisher and the day only; a date in the text needs a fact with it in the same sense.
* `draft`: the story in one call, then what to do and what is not known in a second one.
* `verify`: every sentence with the numbers of its facts, then the same sentences piece by piece (`COMPARE`). The contract's checks
  run on exactly these facts.
* `repair`: three rounds at most; the hint names the word, the number or the piece that is wrong, and the facts nobody has told yet
  while the story is short. Words of the trade (`JARGON`) are asked for, never a reason to refuse.
* At the end a sentence that still fails goes, a headline is asked for alone when none passed. 60 calls at most, about a minute.
* The claim sends `extensions: [group_cve_facts, vendor_investigation]`. A plugin before release .8 refuses that once with HTTP 400; the
  worker then asks without the new word until it is restarted (`claim_extension_unknown` in the log).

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

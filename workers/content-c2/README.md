# Content Agent C2 worker (PC side)

Implements the PC part of `docs/content-agent-c2/WORK-SPLIT-v3.md` against contract commit
`bf540272c1c20e094d8923f37c9ec7536e9f833b`: protocol 2.2, document 3 (`ARTICLE-v3.md`), facts policy c2-facts/6, caps
c2-caps/2, approved product context c2-context/1, style c2-style/1, prompts c2-prompts/1 (text revision 7). The worker
negotiates exactly this tuple before any claim: a VPS that offers another protocol, facts policy, context, document or caps
revision (also a VPS that offers 2.1 and 2.2 together) is treated as 426 `UNSUPPORTED_PROTOCOL`, nothing is claimed and
`serve` keeps running and prints `WAITING`. Historical 2.1 jobs/results keep their own schemas and validators
(`validate_job_21`, `validate_result_21`, `Schemas(revision='2.1')`) and are regression-tested; the worker never sends a
document 3 result for a 2.1 lease.
The vendor host allowlist and the Microsoft JSON adapter are VPS enrichment (per-environment configuration); the worker does
not fetch anything and does not re-apply the host list (the contract's own explained cycle uses `example.invalid`).
Not connected to any VPS. The staging profile exists but needs owner-provisioned credentials (below).

## Layout

| Path | Purpose |
|---|---|
| `c2worker/jsonutil.py` | strict JSON (no BOM, duplicate names, NaN, surrogates, depth > 32), RFC 8785 JCS, hashes |
| `c2worker/schemas.py` | local draft 2020-12 registry, asserted formats; the 2.1 root files, the v2.2 schemas and the approved context records are pinned byte-exactly (LF) to the contract commit (`contract-pin.json`, 50 files) |
| `c2worker/contexts.py` | c2-context/1: registry, annotations and records of the approved product notes; verifies the frozen context source (raw and JCS hashes, release commit = exactly the owner-approved release bf540272 (the pinned contract commit, the same as the VPS; the contract examples' synthetic identifier is refused), fragment texts, field map, name-fact locations) |
| `c2worker/document3.py` | independent document 3 validator in the contract's check order and codes (structure, citations [n], key facts, literal version table, roles and context scope of every attribution, c2-facts/6 bindings, style) |
| `c2worker/article.py`, `prompts3.py` | document 3 generation: plan (lead) -> draft (body + lead fixes) -> verify (fixes), on one model; code builds key facts, the version table, source numbers, [n] markers, attributions and bindings; per-field findings with concrete causes; a verify replacement that adds a finding is reverted; the final document is checked whole |
| `c2worker/facts.py` | c2-facts/5 scanner (Unicode 15.1; list prefixes `- `, `* `, `N. ` are syntax, replaced by a same-length sentinel before the NFC comparison copy with code-point map; ASCII folding; longest ledger alias first, no glued names, then chains, caps, markers); builds fact bindings |
| `c2worker/validate.py` | 2.2 job/result checks (support units, context, document 3, provenance, credentials) and the historical 2.1 job checks (hashes, ledger re-verification, fragment-only ledger, reference links, brief target = scope target, gate) and result checks (model policy, provenance, credentials, facts, references, format and sections of the brief, attributions) |
| `c2worker/attribution.py` | v2.1 claim attribution built by code: exploitation -> CISA KEV, affected versions / fix / workaround -> received vendor bulletin, description -> NVD or bulletin; every entry cites a passage that states its claim (the same lexical explicit-passage test as the VPS, "locator text"; a KEV record without such a passage supports no exploitation sentence); news_explained needs what_happened / who_is_affected / what_to_do entries; a lexical guard (not semantic entailment), failures are `EVIDENCE_INSUFFICIENT` on the wire |
| `c2worker/transport.py` | outbound HTTPS client for the five routes: exact origin, no proxy/redirect, TLS >= 1.2, retries, 429/503 Retry-After, 20/min |
| `c2worker/ollama.py` | loopback-only Ollama (127.0.0.1:11434), structured JSON via `format`, no pull, one model in VRAM |
| `c2worker/prompts.py` | c2-prompts/1, text revision 3: news_brief and news_explained ("Illustration: " label, the six frozen guidance lines verbatim), rules mirroring c2-facts/5 (list items), sources cited by role at most once per section (no "according to" in every line), versions only from the bulletin; verify findings name the cause (marker, verb + name at line start, glued name, unlisted acronym, chain); evidence as escaped untrusted JSON block (fragments only) |
| `c2worker/pipeline.py` | plan -> draft -> verify, at most one fallback restart on the backup, provenance per call |
| `c2worker/worker.py` | status/claim loop, heartbeat thread (45 s), pause/drain, spool replay, failure handling; job phases (begin, check, generate, local checks, finish) shared by both modes |
| `c2worker/telegram.py` | outbound-only Telegram Bot API (sendMessage; one getUpdates for the chat id); token from the vault, never logged |
| `c2worker/stepapi.py` | step mode for n8n: local HTTP API on 127.0.0.1 (status, claim, generate, verify, submit, fail) over the same phases; state in the spool |
| `c2worker/storage.py`, `vault.py` | owner-only ACL, DPAPI-encrypted spool and 30-day journal, Windows Credential Manager (read only) |
| `c2mock/server.py` | local mock of the VPS routes (127.0.0.1) for tests |
| `tests/` | v2.2 schema + policy vectors, both 2.2 cycles, context negatives, historical 2.1 vectors (incl. 290 facts vectors), full cycle against the mock, resilience, step API (`python -X utf8 -B -m unittest discover -s tests`) |
| `e2e/` | synthetic v2.1 cards (five base, five long-name) and the end-to-end runner with real Ollama: `run_e2e.py <out> [base\|facts4\|spec.json] [frozen-input.json ...]`; a local card spec (for example pilot evidence plus synthetic bulletin fixtures) builds news_explained / news_brief jobs (outputs only outside the repository) |
| `tools/diff_vps_php.py` | differential check against the VPS PHP checker (run in the pinned offline PHP image) |
| `tools/xcheck_contract_v3.py` | worker vs the contract's reference implementation: 106 policy vectors, both cycles, seeded mutation fuzz (run on an LF checkout; CI) |
| `tools/dump_vps21_inputs.php`, `e2e/fixtures/` | offline dump of the vps-21 parser/scope/ledger path for the three saved bulletins (Drupal, Vates, MSRC RSS); the CISA KEV records are the verbatim catalog entries in `e2e/fixtures/cisa-kev-targets.json` (public feed, catalog 2026.12.10), not the VPS test's synthetic KEV template |
| `e2e/bench3.py`, `run_bench3.py`, `render3.py` | document 3 benchmark with real Ollama on those fixtures (hand-made, labelled synthetic support; context source from the approved release bf540272): time per call, local result check, JSON + text view (outputs only outside the repository) |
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
* **Context release vs the contract's reference implementation:** the worker and the VPS accept only the approved
  release bf540272; the contract examples and `policy_reference.py` use (and the latter requires) the synthetic
  identifier. Tests move the examples onto the approved release (`tests/contract_examples.py`, a labelled fixture), and
  the cross-check gives the oracle each snapshot as published and the worker the same snapshot on the approved release.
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
| `notify` | Telegram message after the ack (draft or failure); problems answer `notify_failed`, never fail the job | a sent message is not repeated |
| `notify_error` | n8n error branch: Telegram message with the step and code of the last step error this process recorded (nothing from the request is used); generic `NO_WORKER_CODE` without one | same step+code+job at most once in 6 h |

Responses are summaries (status, duration, job id, attempt, model, fact counts, rule codes), never evidence or article
text. A restart of `serve` resumes a job that already has a result (heartbeat resumes while the server lease is live);
a job without a result is not regenerated: `claim` answers `LEASE_ABANDONED_AFTER_RESTART` until the server lease
expires. A 401/403 from the VPS halts the step mode (`WORKER_HALTED`) until the operator restarts it; the spool is kept.
Run either `run` or `serve`, not both at once (they share the spool and the worker identity).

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

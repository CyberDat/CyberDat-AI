# Content Agent C2 worker (PC side)

Implements the PC part of `docs/content-agent-c2/WORK-SPLIT.md` against contract commit
`ae67f893a28b3085c3dbc72fa33b9e437d852617` (protocol 2.1, facts policy c2-facts/5, caps c2-caps/2, prompts c2-prompts/1,
vendor domains c2-vendor-domains/2). A VPS that offers only protocol 2.0 / c2-facts/4 is refused (fail closed; `serve` keeps
running and prints `WAITING` until the VPS offers 2.1); the prompt text is revision 3 under the wire value c2-prompts/1, which
is a const of the contract.
The vendor host allowlist and the Microsoft JSON adapter are VPS enrichment (per-environment configuration); the worker does
not fetch anything and does not re-apply the host list (the contract's own explained cycle uses `example.invalid`).
Not connected to any VPS. The staging profile exists but needs owner-provisioned credentials (below).

## Layout

| Path | Purpose |
|---|---|
| `c2worker/jsonutil.py` | strict JSON (no BOM, duplicate names, NaN, surrogates, depth > 32), RFC 8785 JCS, hashes |
| `c2worker/schemas.py` | local draft 2020-12 registry, asserted formats, schema files pinned to the contract commit (`contract-pin.json`) |
| `c2worker/facts.py` | c2-facts/5 scanner (Unicode 15.1; list prefixes `- `, `* `, `N. ` are syntax, replaced by a same-length sentinel before the NFC comparison copy with code-point map; ASCII folding; longest ledger alias first, no glued names, then chains, caps, markers); builds fact bindings |
| `c2worker/validate.py` | job checks (hashes, ledger re-verification, fragment-only ledger, reference links, brief target = scope target, gate) and result checks (model policy, provenance, credentials, facts, references, format and sections of the brief, attributions) |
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
| `tests/` | contract vectors, full cycle, resilience, checker behaviour (`python -X utf8 -B -m unittest discover -s tests`) |
| `e2e/` | synthetic v2.1 cards (five base, five long-name) and the end-to-end runner with real Ollama: `run_e2e.py <out> [base\|facts4\|spec.json] [frozen-input.json ...]`; a local card spec (for example pilot evidence plus synthetic bulletin fixtures) builds news_explained / news_brief jobs (outputs only outside the repository) |
| `tools/diff_vps_php.py` | differential check against the VPS PHP checker (run in the pinned offline PHP image) |
| `n8n/content-c2.workflow.json`, `n8n/README.md` | n8n scenario (import) and the owner's instructions (Russian) |
| `e2e/n8n_harness.py` | test bench for the n8n scenario: mock VPS with a control port + worker in step mode |

## Chosen behaviour (where the contract leaves a choice to the worker)

* **Unsupported fact or name in the final text:** no regeneration. PROTOCOL-v2 s.7 allows only plan/draft/verify plus one
  fallback restart, and a fact problem is not a fallback reason. The deterministic checker runs after the draft call and its
  findings go into the verify call (the in-pipeline correction). If the verified text still fails: `fail` with
  `LOCAL_FACT_CHECK_FAILED` (non-retryable, human review). Nothing invalid is ever sent with `complete`.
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

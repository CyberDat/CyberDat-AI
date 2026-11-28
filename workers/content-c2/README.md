# Content Agent C2 worker (PC side)

Implements the PC part of `docs/content-agent-c2/WORK-SPLIT.md` against contract commit
`5fd1701e694f3a1ef0840f33fe0854499cd13774` (protocol 2.0, facts policy c2-facts/2, caps c2-caps/1, prompts c2-prompts/1).
Not connected to any VPS. The staging profile exists but needs owner-provisioned credentials (below).

## Layout

| Path | Purpose |
|---|---|
| `c2worker/jsonutil.py` | strict JSON (no BOM, duplicate names, NaN, surrogates, depth > 32), RFC 8785 JCS, hashes |
| `c2worker/schemas.py` | local draft 2020-12 registry, asserted formats, schema files pinned to the contract commit (`contract-pin.json`) |
| `c2worker/facts.py` | c2-facts/2 scanner (Unicode 15.1, NFC comparison copy with code-point map, ASCII folding, caps, markers); builds fact bindings |
| `c2worker/validate.py` | job checks (hashes, ledger re-verification, invariants) and result checks (model policy, provenance, credentials, facts, references) |
| `c2worker/transport.py` | outbound HTTPS client for the five routes: exact origin, no proxy/redirect, TLS >= 1.2, retries, 429/503 Retry-After, 20/min |
| `c2worker/ollama.py` | loopback-only Ollama (127.0.0.1:11434), structured JSON via `format`, no pull, one model in VRAM |
| `c2worker/prompts.py` | c2-prompts/1: rules mirroring c2-facts/2, evidence as escaped untrusted JSON block |
| `c2worker/pipeline.py` | plan -> draft -> verify, at most one fallback restart on the backup, provenance per call |
| `c2worker/worker.py` | status/claim loop, heartbeat thread (45 s), pause/drain, spool replay, failure handling |
| `c2worker/storage.py`, `vault.py` | owner-only ACL, DPAPI-encrypted spool and 30-day journal, Windows Credential Manager (read only) |
| `c2mock/server.py` | local mock of the VPS routes (127.0.0.1) for tests |
| `tests/` | contract vectors, full cycle, resilience, checker behaviour (`python -X utf8 -B -m unittest discover -s tests`) |
| `e2e/` | five synthetic cards and the end-to-end runner with real Ollama (outputs only outside the repository) |
| `tools/diff_vps_php.py` | differential check against the VPS PHP checker (run in the pinned offline PHP image) |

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

## Connecting to the VPS (owner steps, not done)

1. Operator provisions on the VPS: worker id, key id (UUID), 256-bit token verifier (90-day expiry), the separate worker-only
   Basic account limited to the five v2 paths, and the allowlist with the actual digests:
   `gemma4:31b sha256:17ba34c06c801ba22f6047bab21ced9429c6d43e0e42ecf339b0f3e5a61e8d97`,
   `qwen3.8:27b sha256:aaee06c39dcf2437cde036998d960e1fc1494b8191be7cc9657d01e509097813`.
2. On this PC (values are typed at the hidden prompt, never on the command line):
   `cmdkey /generic:cyberdat-c2/worker-token /user:<worker id> /pass` and
   `cmdkey /generic:cyberdat-c2/staging-worker-basic /user:<basic user> /pass`.
3. Copy `config.example.json` to `%LOCALAPPDATA%\CyberDat\content-c2\config.json`; fill in worker id and key id only.
4. `py -V:3.13 -m venv %USERPROFILE%\.cyberdat-c2-venv` and `pip install -r requirements.txt` (Python 3.13 is required).
5. `python -X utf8 -m c2worker check --config <config>` must print PASS (vault entries present, Ollama loopback only, ACL).
6. Only after the VPS side is installed and the pilot is approved: `python -X utf8 -m c2worker run --config <config>`.

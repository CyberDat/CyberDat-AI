# Content Agent worker protocol 2.1 — normative contract

Status: v2.1 specification only; **this revision enables no endpoint, account, key or generation and changes no installed v2.0 component**. Owner decisions: 28 November 2026. Base: `d0df9ca3698336ea0ee770c00821f04adeaf61af`. MUST/MUST NOT/SHOULD have their ordinary normative meanings. All dates/times on the wire are UTC; operator display may use Europe/Berlin.

## 1. Boundary, versions and encoding

The PC initiates every HTTPS connection. VPS never contacts the PC, Ollama or port 11434. Ollama remains loopback-only. Source material cannot supply a callback, model URL, command, template executable or extra retrieval URL. v1 remains mock-only and unchanged; v2 projects existing queued real jobs into the schemas here. It does not reinterpret historical v1 briefs or documents.

API origin in staging: `https://staging.cyberdat.eu`. Prefix: `/wp-json/cyberdat-content/v2`. Each of the five routes below accepts **POST only**; status is also the idle heartbeat. No GET claim, long-poll, browser cookie session or inbound PC service. Future production requires a separately approved environment profile; it is not enabled by this contract.

Required request headers on every route:

| Header | Value |
|---|---|
| `Content-Type` | `application/json; charset=utf-8` (plain application/json also accepted) |
| `Accept` | `application/json` |
| `Accept-Encoding` | `identity` |
| `X-CyberDat-Protocol` | `2.1`, equal to body protocol |
| `X-CyberDat-Worker-Id` | Operator-assigned `[a-z0-9-]{1,32}` |
| `X-CyberDat-Key-Id` | UUID identifying the active token verifier; not a secret |
| `X-CyberDat-Worker-Token` | 256 random bits encoded as 64 lowercase hex characters; from Windows Credential Manager |
| `Authorization` | Staging-only Basic credentials for a **separate worker-only account**, from the same Windows vault |

No credentials in URLs, JSON, arguments, tracebacks, telemetry or examples. Basic account has no WordPress account/capabilities and must be denied outside the five exact API paths. Nginx validates Basic Auth; PHP receives worker headers, not the Basic secret. Existing admin Basic credentials must not be provisioned to the PC. Creating the separate account and implementing its route restriction require the later deployment permission.

Canonical request paths have no trailing slash or query string; no case, percent-encoding or `?rest_route=` aliases. Reject alternate routing without redirecting credentials. These checks apply before dispatch, including requests whose authentication would otherwise be valid.

TLS CA and hostname verification MUST stay enabled, minimum TLS1.2; no proxy inherited from environment, redirect following, downgrade or alternate origin. A 3xx is a transport failure, not authorization to resend credentials. Nginx Basic challenge401 is not API success; retry only with the configured credentials to the same original URL. Never treat a401 as200 because some body resembles the application.

JSON is UTF-8, no BOM, duplicate object names, unpaired surrogates, NaN/Infinity or compressed bodies. Reject depth greater than32 before expensive validation. Strings are not silently repaired. Article text uses LF and no C0 controls other than LF/tab; reject HTML, Markdown links, executable markup, bidi and zero-width format controls. Sources are data objects, not links generated inside prose. JSON Schema character limits are supplemented by byte budgets below.

Schemas use [JSON Schema draft2020-12](https://json-schema.org/draft/2020-12/json-schema-validation). `format` assertions MUST be enabled; URI format alone does not establish allowed-source membership. Load the supplied local schema registry, never fetch a $ref from the network at validation time. `$id` URLs identify contracts, not promises that schemas are hosted at those URLs.

Protocol header mismatch/missing or unsupported major/minor yields426 `UNSUPPORTED_PROTOCOL` with `X-CyberDat-Supported-Protocols: 2.1`; do this before strict body schema validation. Both sides support exactly2.1 and `c2-facts/5` here. Unknown fields are errors, not forward-compatible extras. A future change to required fields, validation, caps exceptions, hashes or allowed behavior requires a new negotiated revision; do not guess compatibility. Worker queries status at startup before claim. Version1 must not become a fallback for real jobs. The owner-authorized v2.1 revision requires c2-facts/5 with unchanged c2-caps/2. Existing installed v2.0/c2-facts/4 is incompatible with new jobs and is not changed by this document commit. A peer offering only c2-facts/1 or c2-facts/2 is incompatible: return426 UNSUPPORTED_PROTOCOL and X-CyberDat-Supported-Facts-Policies:c2-facts/5 before full schema validation. Snapshot now carries caps_revision instead of glossary_revision; implementations pin this contract commit, not a mutable schema URL.

All JSON responses have `Content-Type: application/json; charset=utf-8`, `Cache-Control: no-store`, `X-Robots-Tag: noindex, nofollow`, `X-CyberDat-Protocol:2.1`. No response includes a token except a new per-job lease token in an authenticated claim. Successful response request_id equals the request's UUID. The caller uses a fresh request_id for a new logical operation; retries of that exact operation retain it. Durable idempotency uses claim_id/submission_id/failure_id, not request_id alone.

## 2. Schemas and authoritative input

`schemas/content-agent-c2/` is normative alongside this document and FACT-CHECK. Each endpoint schema has `$defs/request` and `$defs/response`; its root accepts either. `error.schema.json` is the common application error. `common.schema.json` contains referenced types. Every object has explicit fields and additionalProperties=false. Examples are synthetic and not credentials or production model digests.

Job contains `input`, `input_sha256`, and `lease`. `input` contains job_id/revision, derived brief, immutable evidence snapshot, evidence_sha256, generation policy. Brief is explicitly `cyberdat-content-worker-brief/2.1`, **derived from**, not falsely named as, the existing `cyberdat-content-brief/2`. The original v1-format brief remains in storage; its C2 projection excludes arbitrary extra metadata and preserves source/version lineage. Only topic-selected source fragments and their frozen fact ledger supply facts; source metadata and reference links are provenance, not factual authority (EVIDENCE-v2.1.md). Subject/editorial guidance are instructions, not extra fact sources. Before queue/claim the VPS checks that guidance factual values are also in the snapshot. A hash proves identity, not factual correctness or licensing.

SHA256 hashes are lowercase hex of UTF-8 [RFC8785 JCS](https://www.rfc-editor.org/rfc/rfc8785) bytes, without trailing LF:

* evidence_sha256 = JCS hash of the entire evidence_snapshot object, including ledger and policy IDs.
* input_sha256 = JCS hash of the entire job.input object. No lease, token, request_id or input_sha256 is included recursively.
* result_sha256 = JCS hash of the complete result object, including provenance/local_checks, excluding the complete envelope and transport identity.
* Source content_sha256 is the original persisted Research content_hash (or the explicitly pinned enrichment content-version hash), not a recomputation over a clipped visible excerpt. The VPS keeps the job-local source_id→Research item/enrichment version mapping. Evidence_sha256 separately protects the exact projected source text, metadata and ledger. The synthetic fixture uses a hash of its complete single source paragraph as its synthetic source-version hash.

JCS does not normalize Unicode or reorder arrays. Fact comparison normalization is separate. All protocol numeric fields are I-JSON-safe integers except permitted temperature constants; factual numeric quantities live in text/ledger canonical strings. Clock timestamps are second-precision `...Z`; fractional timestamps are not accepted in2.1.

For any stale source/revision/gate, the server does not edit an active snapshot. It fences the lease; a human-reviewed new revision is required. Capture selected source and enrichment version hashes when creating the immutable C2 snapshot. Recheck current Research evidence at claim and complete without changing Research. Existing insufficient paper/threat/AI deep-analysis jobs remain ineligible; `human_scoped_analysis` is a reserved representation only when the independently reviewed sufficiency policy actually supports that scope. No manual flag may pretend full text or semantic evidence exists.

Cross-field invariants: source IDs unique in snapshot; fragment IDs globally unique; fact IDs unique; source references and fragment IDs in a result unique and bound to that source; locations resolve to the stated source and an existing string; ledger spans have start<end and match the frozen text. Source URLs are retained only through the existing public/sensitive-URL adapter policy; the synthetic example.invalid exception belongs only to fixtures. Subject/guidance cannot add facts. Title is single-line without tabs; body LF policy remains as above. Any duplicate or broken reference fails validation, not silent deduplication.

## 3. Routes

All routes require both staging Basic Auth and worker authentication. Tokens authorize only these actions for that worker. They never grant list-all-jobs, source selection, edit, approve, publish, enrichment or administrator privileges.

| POST path suffix | Request / response schema | Successful result | Idempotency and state |
|---|---|---|---|
| `/status` | status.schema.json request/response |200 server_time, versions/policy, control, last_seen, key expiry, own active lease metadata | Idle heartbeat. Only last_seen/rate metadata change; no claim/recovery/generation. Repeated identical request is safe, not an immutable historical snapshot. |
| `/claim` | claim.schema.json request/response |200 with one job or job:null; control always present | claim_id UUID plus hash of capabilities bound to worker. Same claim_id returns the same still-active lease, never renews it or creates a second attempt. A changed body with the same ID409 conflict. Null receipt cached60s; next poll uses a new claim_id. Once its lease is completed/expired/fenced, repeating that ID409 STALE_LEASE; use status to reconcile. |
| `/heartbeat` | heartbeat.schema.json request/response |200 matching lease_id, new expiry, fixed attempt_deadline, control | Verify identity/active lease and phase, then extend. Same request_id replay returns its original ack and does not extend again. New heartbeat uses a new request_id. No partial document. |
| `/complete` | complete.schema.json request/response |200 stable job/version/result hash, draft_ready, checks, idempotent flag | Persist worker+job+submission_id+input/result hashes transactionally. Exact replay returns same version even after lease expiry or human review; do not resurrect or alter the current job. Changed result with same submission_id409 IDEMPOTENCY_CONFLICT. New submission requires live lease. |
| `/fail` | fail.schema.json request/response |200 queued, attempts_used, disposition, nullable next_attempt_at | failure_id bound to worker/job/lease and complete failure object. Exact replay returns original ack; different payload409 conflict. Unknown lease cannot fail another job. |

Identity in heartbeat/complete/fail includes job_id, lease_id, secret lease_token, attempt, input_sha256. Validate worker binding, attempt fence and hash, not just job_id or possession of a leaked job URL. Status current_job_id is a claim about the worker's state; server returns only that worker's own lease and never changes ownership based on the claim.

Durable ack records remain at least as long as the associated draft/job is retained. Replays after token revocation still fail auth. Valid authenticated replay of a saved completion may be acknowledged after input changes, but **no new write or status rollback** is allowed. Unknown submission with stale input409. Operational request-id receipts for heartbeat/status/claim may expire after24h; completed submission/failure acknowledgements have the longer job lifetime. Requests older than their lease cannot be turned into new work by receipt expiry.

## 4. Queue, leases and recovery

Storage statuses remain selected, queued, processing, draft_ready, in_review, approved, rejected. v2 adds execution/block-reason metadata; no published state or worker transition into in_review/approved. UI must distinguish attempts exhausted/needs review without inventing successful publication.

* Only human-selected unchanged Research evidence can create a real job. Human queued transition must pass the evidence gate and snapshot checks. Claim repeats those checks under a transaction, selects at most one eligible job and creates a unique attempt fence. One active job per worker; competing claim returns409 ACTIVE_JOB_EXISTS (same claim_id replay excepted).
* Initial lease180s; heartbeat every45s during work, including model calls. Each valid heartbeat sets expiry=min(server_now+180s, attempt_started+900s). It never moves the fixed900s deadline. Server UTC is authoritative. At now>=expiry the lease is expired, with no hidden grace period.
* Worker stops/discards its work if it cannot renew before expiry; it may retry a saved completion only to learn whether it was already accepted. A900s processing budget includes generation, QC and submission. Generation itself is capped840s, leaving delivery time.
* Recover expired leases before a new claim, at most20 rows per transaction pass, fencing the previous attempt, retaining input/attempt history and clearing active lease. No collector or autonomous generation dependency is introduced. If no worker is running, expired processing is shown as stale; recovery occurs at the next claim, not a newly installed timer.
* At most3 attempts per editorial job revision. Retry delay after attempt n is min(3600,60×2^n) seconds, thus120s then240s. Rate/transport retries of the same HTTP operation do not count as generation attempts.
* On third failed/expired attempt: stored state queued, attempts=3, disposition=needs_human_review, next_attempt_at=null; claim excludes it. The Content Queue shows a clear reason. Human reviews then uses existing rejected→selected→queued transitions (starting by rejecting this queued job); the final queued transition resets the attempt budget in a new audited revision and clears only the reviewed v2 block metadata. It must repeat source/gate/snapshot checks. No silent loop or worker reset operation.
* Earlier non-retryable failures or deterministic QC rejection also set needs_human_review at the actual attempt count, with a v2 block reason. Do not falsify attempts=3 if only one ran. Claim's v2 eligibility predicate excludes blocked jobs; the v1 TEST-only selector remains unchanged. New execution/block metadata is additive implementation work, not a claim the existing schema already stores it.
* A complete or fail races safely with expiry, another worker or human transition: row lock + fence/revision/source/auth recheck, then version/status/audit/ack in one commit. Failure to archive/write/validate never advances editorial state. A DB rollback cannot produce a successful ack.

Server decides retryability; worker's failure.retryable is advisory. MODEL_UNAVAILABLE/MODEL_TIMEOUT may retry if allowance remains; invalid JSON may use the one in-attempt fallback then fail. Local facts/schema/credential failures and CANCELLED require human review; LOCAL_STORAGE_FULL blocks this worker until it can persist its result safely. Raw exception text is not an accepted failure field.

## 5. Pause and drain

Control.mode is running, paused or draining. poll_after_seconds is30–60 in normal operation; stop_after_current is true iff draining.

* running: eligible claims allowed.
* paused: no new job; current live job may heartbeat/complete/fail. Idle worker continues bounded status/polling.
* draining: no new job; a worker with a lease finishes it within its existing deadline, submits/fails, then stops its loop. Idle worker stops after recording status. Restart requires an operator or a later explicit worker launch; do not poll forever after drain.

Pausing/draining is not revocation and does not extend a lease. A worker sees control in status/claim/heartbeat. Token revoke immediately blocks all new operations, including heartbeat/complete; it cannot retract data already delivered to the PC. Check verifier/expiry/revocation on every request without positive-auth caching and again at the write transaction's commit boundary. Revocation and completion serialize on credential state: an ack committed before revocation remains valid; a completion ordered after revocation is rejected.

## 6. Authentication lifecycle

Per-worker256-bit token, root-controlled verifier store outside webroot; only SHA256 verifier, key_id, worker_id, issued_at, expires_at, revoked_at and scope metadata on VPS. Constant-time comparison. No WordPress application password or WP admin session on PC. Windows Credential Manager holds token and separate Basic secret; spool/model logs must not contain them.

Expire token exactly90×86400s after issue; operator provisions replacement before expiry. A rotation may allow old/new keys for at most24h, never extending the old key beyond90days. Revocation applies immediately to either key individually or the worker as a whole. No worker issuance/rotation endpoint; operator-controlled provisioning/revocation is out of scope of worker API. If key expiry is within900s, status/active-job submission stay allowed until actual expiry, but new claim403 KEY_EXPIRING asks for rotation; do not start a job that cannot finish under its key.

Token loss, expiry or Basic credential failure is not repaired by falling back to shared admin credentials. Clear only the failed request's secrets from memory/log context, pause worker and notify operator without revealing credential values. This documentation creates no credential or account.

## 7. Model policy and provenance

Job allows exactly primary gemma4:31b then backup qwen3.8:27b, with **operator-approved actual `sha256:` digests**. Fixtures use synthetic digests; no real job may use them or treat a model name alone as pinning. VPS owns allowed names/digests/parameters. Worker cannot download/pull an unknown model or select an unlisted fallback automatically.

The claim capabilities list must contain both policy model names for issuance; otherwise422 MODEL_NOT_ALLOWED, no lease or attempt consumed. Status may report the actually installed subset for operator diagnosis. After receiving a job the worker checks both actual local digests against the pinned values before any call; mismatch fails safely, never replaces the server's digest with a reported one. Capability reports themselves are not proof of installation.

num_ctx=16384. News/vulnerability temperature0.3; other supported, evidence-approved analysis temperature0.5 (0.6 only if that exact job policy selects it). max_output_tokens128–4096 per model call; job supplies one exact parameter set used by every call. Validate final and every call against it.

Three successful stages plan→draft→verify use one model/digest. On primary unavailable, timeout or invalid JSON, at most one fallback is allowed: restart all three stages on the approved backup, record the primary failed/abandoned work and fallback_reason. No mixed-model final pipeline; max6 calls, each≤90s and total generation≤840s. No automatic model-level retry beyond these calls. Successful calls from an abandoned primary pipeline are discarded for content but remain metadata; no raw content is uploaded.

Provenance includes worker/Ollama versions, actual model/digest/parameters, prompt-template revision, UTC start/end, monotonic total duration, ordered call metadata, token totals and local checks. Calls have sequential indices, stage, model/digest/parameters, outcome and duration. Final three calls must be successful plan/draft/verify on the reported final model. Primary success has no fallback reason; backup success requires the reason and preceding primary attempt. Tokens are input/output counts or both null with not_reported; never substitute0 for unavailable counters. Totals sum all calls when every call reports counts; otherwise totals null/not_reported. VPS compares policy and plausible budgets, but telemetry from an untrusted PC is **not remote attestation** of the model/GPU.

Provenance cross-field checks: started_at<=completed_at; absolute difference between UTC elapsed time and monotonic duration<=5000ms; completed_at within300s of server receipt; sum(call durations)<=total duration+1000ms; per-call reported input tokens<=num_ctx and output tokens<=max_output_tokens. Null token counters are allowed only as both-null/not_reported. A failed call may report null rather than invented counts. All check failures are INVALID_PROVENANCE; worker must fix an inaccurate local clock before real work, not change server time. HTTP receipt/retry time is separate from inference duration. No check turns self-reported provenance into attestation.

Result document contains title, summary, four ordered sections, source/fragment references and fact bindings. No arbitrary HTML, URLs in prose, quotations or executable artifacts. `illustration_prompt` is optional and nullable for future use; non-null is422 ILLUSTRATION_DISABLED in2.1. It must not bypass fact checks when a future revision enables it. No image generation/upload route is created.

## 8. Rate, size and overload

Normal idle poll interval is the server's poll_after_seconds30–60s (server assigns jitter); status replaces one idle poll at startup and at least every60s of idle time. Never run overlapping HTTP calls. During active work, heartbeat every45s; no claim loop. Network retries keep the idempotency ID and body, max3 transport attempts, timeout20s each, and obey Retry-After. Budget must still fit the lease; do not renew locally without server ack.

| Limit | Hard bound |
|---|---:|
| Request body any route |65,000 UTF-8 bytes |
| document serialized with JCS |60,000 bytes |
| Job object |240,000 bytes |
| Full JSON response, including wrapper |256,000 bytes |
| JSON depth |32 |
| Sources / ledger facts / fact bindings |20 /1000 /1000 |
| Total sources' fragments |200 (also enforced beyond per-source schema caps) |
| Authenticated requests |20/min/worker across keys/routes/retries |
| Active leases per worker |1 |
| Queue / immutable versions |1000 jobs /10 versions per job |

Validate response budget **before** granting lease; no silent truncation. Claim that cannot fit returns413 JOB_TOO_LARGE, marks that job blocked for human review and does not consume a generation attempt; it must not block unrelated eligible jobs indefinitely. A too-large result is rejected without storing an unvalidated body. Queue/version capacity does not trigger deletion of protected history;503 CAPACITY_UNAVAILABLE and visible operator action.

Per-worker rate budget includes idempotent replays and all keys to prevent rotation bypass. Nginx endpoint protection before PHP and body parsing is implementation work; protect invalid-token floods without changing other routes' policy.429 RATE_LIMITED includes Retry-After:60 and matching JSON retry_after_seconds.503 temporary capacity/DB failures use Retry-After:60 (operator may configure a larger fixed bounded value≤86400, same header/body); worker must wait that delay even when>60. Do not turn429 into generation failure/requeue. No infinite retry; after transport exhaustion retain safe spool and wait next scheduled attempt/operator as appropriate.

## 9. Errors and priority

Application errors use error.schema.json. message is the fixed safe text below, never input excerpts, SQL, local paths, prompts or tracebacks. error.code, not English text, drives worker logic. request_id=null is allowed if no trustworthy ID could be parsed. Authentication and size limits precede full JSON parsing; protocol version then schema, identity/hash/state and semantic/QC checks follow. For equal-priority semantic errors, report the lexicographically smallest JSON pointer then earliest code-point offset, then code alphabetically; do not disclose other jobs.

Fact-check errors use the explicit field and per-atom precedence in FACT-CHECK, ahead of the generic equal-priority rule. If multiple categories fail, deterministic order is input/hash integrity → source/gate → model/provenance → text safety → facts → remaining bindings/source-reference consistency. A single safe code is returned, never a partial rejected draft or full list of its words.

| HTTP | code(s) | Fixed message; retryable |
|---|---|---|
|400|INVALID_JSON|Invalid JSON.; false|
|400|INVALID_SCHEMA|Request does not match schema.; false|
|401|AUTH_REQUIRED|Authentication required.; false|
|403|WORKER_FORBIDDEN, KEY_EXPIRED, KEY_REVOKED, KEY_EXPIRING|Worker access denied.; false|
|405|METHOD_NOT_ALLOWED|POST required.; false; Allow:POST|
|409|STALE_LEASE, INPUT_CHANGED, IDEMPOTENCY_CONFLICT, ACTIVE_JOB_EXISTS|Job identity or state conflict.; false|
|413|REQUEST_TOO_LARGE, JOB_TOO_LARGE, RESULT_TOO_LARGE|Payload exceeds limit.; false|
|415|UNSUPPORTED_MEDIA_TYPE|UTF-8 JSON required.; false|
|422|EVIDENCE_INSUFFICIENT, FACT_NOT_IN_EVIDENCE, FACT_AMBIGUOUS, UNSUPPORTED_FACT_FORMAT, UNBOUND_FACT, UNKNOWN_NAME, ILLUSTRATION_DISABLED, MODEL_NOT_ALLOWED, INVALID_PROVENANCE, ACTIVE_CONTENT, CREDENTIAL_LIKE_TEXT|Content validation failed.; false|
|426|UNSUPPORTED_PROTOCOL|Unsupported protocol revision.; false|
|429|RATE_LIMITED|Request rate limit reached.; true|
|503|CAPACITY_UNAVAILABLE, DATABASE_UNAVAILABLE|Service temporarily unavailable.; true|
|500|INTERNAL_ERROR|Internal operation failed.; false|

All non-retryable errors have retry_after_seconds=null and no Retry-After. Schema failure or422 does not save a draft; lease remains active until explicit fail, expiry or human cancellation. Worker must send bounded fail for its local validation problem; it must not repeatedly submit the same invalid body. Server records only safe code, not rejected content. Nginx Basic401, edge413/429 or transport5xx may have non-JSON bodies: use HTTP status/header safely, never log body or mark success. API JSON guarantees apply only once request reaches the application. Unknown codes fail closed for operator review.

Credential safety is deliberately bounded: worker scans the entire proposed result (not just article) for exact current token/Basic secret/lease secret, with no allowance for their inclusion as evidence, and for PEM private-key blocks or `Bearer` followed by a non-whitespace token. Server repeats the exact worker/lease-secret and PEM/Bearer checks with the secrets it legitimately receives; the Basic secret is deliberately unavailable to PHP. Such text is CREDENTIAL_LIKE_TEXT. This is not a promise to identify every unknown secret format. No credentials safety implementation may log the matched value; local_checks.credentials_absent cannot substitute for server checks.

## 10. Storage and full synthetic exchange

VPS stores brief, immutable evidence snapshot, validated draft versions, hashes, model/digest/parameters, timestamps, monotonic durations, tokens, both local and independently computed server check outcomes, leases/retries and safe audit. **No prompts, raw model responses, chain-of-thought, transcripts or rejected draft bodies on VPS**, including logs, APM, request capture and DB error traces. Accepted parsed document is the editorial artifact, not a raw transport/model-response archive. Existing historical data is not deleted. A separate owner-approved lifetime for VPS editorial history remains necessary; until then preserve it under existing hard capacity and stop new work safely at capacity.

On PC only: encrypted/owner-private prompts and raw responses for30×86400s from original creation, then automatic deletion without refreshing age on copy/retry; exclude tokens, Basic credentials and lease secrets. No backup-of-backup extending30days. Windows vault secrets have their own credential lifetime, not the raw-artifact retention timer. Outbound spool contains only schema-valid pending submission and minimal lease identity, protected by user ACL and encryption, removed after ack or definitive stale rejection; never include it in raw debug exports. An invalid result is not put in a complete spool. Failure to enforce private storage stops the worker.

Complete synthetic JSON messages are in `schemas/content-agent-c2/examples.cycle.json`: status→claim→heartbeat→complete. Snapshot has fictional Northstar Labs/VectorGate, a reserved example.invalid URL, version1.2.1,25November2026,12 deployments and a synthetic CVE. The output uses normalized1.2/date, all names and protected values cite ledger entries. Model digests and zero lease token are explicitly nonfunctional fixtures. Each successful response echoes its own request_id; a repeated complete uses the same submission_id/result and returns version1 with idempotent=true. Fail/retry, invalid-schema and semantic-rejection vectors are in the companion schema-cases and fact-cases files.

Passing JSON Schema is necessary, not sufficient: cross-field hashes, ledger locations, offset coverage, model policy, URL/fragment membership, control consistency, byte/depth budgets and transaction state are mandatory server/worker checks described here and in FACT-CHECK. The documents do not claim that unimplemented semantics have already passed runtime tests.

## 11. v2.1 evidence and explained-news extension

This document supersedes v2.0 **for future jobs only**. See EVIDENCE-v2.1.md, ENRICHMENT-v2.1.md, NEWS-FORMATS-v2.1.md and FACTS5-REVIEW.md; these are normative with the schemas. The five POST route paths and auth scopes stay the same; schema identifiers, protocol headers/capabilities and facts policy become 2.1/c2-facts/5. A 2.0 peer must not claim/interpret these jobs. Keep historical validators pinned for historical replay; no live cross-policy lease conversion, snapshot rewrite or silent fallback. This contract does not install or activate dual-version support.

New input invariants: brief.target equals snapshot.scope.target for supported CVE jobs; target keys are selection context, not facts. scope.audit_sha256 commits to the off-wire private audit manifest; selected source text/links/scope/provenance remain inside evidence_sha256 and input_sha256. reference_links retain safe KEV-notes/NVD-reference URLs without factual authority. Duplicate IDs, dangling link/source references, received links without matching bulletin lineage, source-role forgery or an unscoped ledger location fail INPUT_CHANGED. Every ledger pointer resolves only into an accepted fragments.text string. Schema/HTTP200/detector provenance alone is not proof of scope or source completeness.

document.format must equal brief.allowed_format; sections must equal brief.required_sections. news_explained is only for article_type=news and requires an eligible received vendor source plus the semantic gate in NEWS-FORMATS. JSON Schema's presence check alone is not that gate. summary renders as lead; five ordered sections follow, then the existing sources block. The in_practice body begins `Illustration: ` and all protected atoms are checked identically. result attributions must resolve to cited fragments with the prescribed target/source role; no external reference link can substitute. Unsupported format, insufficient gate or failed attribution yields422 EVIDENCE_INSUFFICIENT; wrong schema shape is400 INVALID_SCHEMA; corrupt identity/hash/location remains409 INPUT_CHANGED. No rejected prose is persisted.

The existing byte/depth, lease180/heartbeat45/deadline900, three-attempt, pause/drain, token, model, privacy and approval rules remain unchanged. Additional fields must fit the old240,000-byte job and256,000-byte response budgets; no silent truncation or budget increase. Accepted source/audit material is not a raw model prompt/response; the existing ban on raw model uploads and rejected draft storage remains absolute. Future rendering only shows safe escaped text/validated links and grants no publication capability.

The new synthetic examples.cycle.json and examples.explained-cycle.json each provide eight messages with recomputed hashes. The examples.fact-cases.json has290 semantic vectors:245 unchanged originals plus45 list-context cases. Separate scope/retrieval vectors exercise decision tables; they do not claim a deployed segmenter, network client or PHP/PC integration has passed. Current running protocol2.0, queue, credentials and batch-1 jobs remain untouched until separately authorized implementation/deployment.

## Protocol 2.5 additive input compatibility — 23.12.2026

[WORKER_INPUT_UNREADABLE](WORKER-INPUT-UNREADABLE.md) is the normative
claim-stage worker rejection: refund one reserved attempt, persist per-build/input
exclusion, N=3/rolling day followed by HOLD and a VPS alert. Existing failure
codes and protocols retain their behavior. The version extension is optional
for old claim requests but mandatory and claim-bound for this new rejection.

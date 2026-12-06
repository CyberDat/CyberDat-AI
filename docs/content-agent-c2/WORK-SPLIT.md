# C2 implementation split and pilot acceptance

Documents/schemas only in this branch; **nothing in this document authorizes implementation, credentials, deployment, model calls or real-card pilot yet**. Owner decisions are fixed by PROTOCOL/FACT-CHECK. Next authorization must name implementation scope and staging installation separately. Model digests and safe credential provisioning must be supplied before real issuance.

## Codex — VPS, estimated2–4 working days after approval

1. Implement five v2 routes and explicit2.1 negotiation without changing v1/mock behavior. Consume these schemas with offline references and asserted formats; enforce duplicate names, byte/depth/text limits before expensive work.
2. Add operator-managed scoped verifier metadata,90-day rotation/revoke, separate Basic worker account and exact path scope. No shared admin credential or staging HTTP exception. Exercise revocation/commit ordering; do not weaken staging safety.
3. Project existing brief/2 into versioned worker brief; freeze evidence/source/enrichment hashes and validated facts ledger. Preserve sufficient-scope gate and human selection; unsupported deep-analysis jobs remain blocked.
4. Reuse transaction/unique/lease primitives with additive v2 execution/block-reason/ack/provenance data. Implement one-job-per-worker,180/45/900 lease, max3 attempts, bounded expiry recovery, pause/drain and truthful needs-review UI. Do not overwrite immutable v1 history.
5. Independently validate result schema, all hashes/facts/spans/source IDs, model policy and provenance. Store accepted version/checks and safe machine audit only; prevent raw body/prompt logging. No publish operation.
6. Isolated SQL/concurrency/replay/rollback/limits tests; backup and restoration check before separately approved installation. No live fake-row filling. Research/Map72h observer, code and timers untouched.

## Claude Code — Windows PC, estimated1–3 working days

1. Implement outbound-only polling/status/lease loop with one job and nonoverlapping requests. HTTPS trust/exact-origin/no-proxy/no-redirect rules, Basic plus token from Windows Credential Manager; no public Ollama port/tunnel.
2. Validate job schema/hash/ledger/policy and local model/digest before inference. Call loopback Ollama using structured JSON format, pinned parameters and bounded3-stage pipeline; at most one approved fallback, no automatic downloads.
3. Run identical deterministic c2-facts/5 and schemas before complete, independent of model “self-check”. Preserve source/span bindings. Invalid output goes to bounded fail, never to complete or WP posts.
4. Send actual per-call provenance/token availability; no raw prompts/responses to VPS. Implement encrypted/private crash-safe spool with stable submission, heartbeat during calls and final reconciliation after restart; no new generation after lost ack.
5. Keep prompts/raw responses only on PC for30days from creation, automatic cleanup without age reset; secrets in vault never in artifacts. Fail safely on insecure ACL/storage, full disk, stale lease, revoked key or transport exhaustion.

## Shared mandatory tests (both sides, no changed expectations)

* All cases in examples.schema-cases.json: valid=true accepted, valid=false rejected under draft2020-12 with formats asserted and no external schema retrieval. Six schema-valid/semantic-invalid vectors remain semantic failures; they must not be relabeled schema errors.
* All examples.fact-cases.json: normalization, quantities/units, numeric words, version/date/CVE boundaries, full/unknown/Unicode names, ambiguity, ordinary vocabulary, unknown name candidates, missing or overlapping span bindings. Neither side may broaden c2-caps/2 or change candidate rules alone.
* JCS/UTF-8 hash examples and no Unicode normalization during hashing; array order preserved. Correct code-point offsets around combining characters and emoji; astral characters cannot turn UTF-16 offsets into accepted wrong bindings.
* Current/expired/revoked credentials, Basic-account path restriction, protocol/header mismatch, token rotation, pause/drain and idle heartbeat; no secrets in request logs or diagnostics.
* Lease expiry/takeover, max attempts, same ID/same result ack, same ID/different result conflict, input change, lost ack, crash/restart, invalid schema/body/depth and429/Retry-After, DB rollback/concurrent claim in isolated VPS test DB.
* Main/fallback model digest and parameters, bad per-call metadata, timeout/cancel, missing tokens explicitly null, denied model download/tool/network action. No source-derived instruction changes policy.
* Independence: rejected Content work never changes Research checkpoints/records, map data, approved editorial history or WordPress posts. No real-publication capability in worker token.

## Relationship to existing v1 — exact base code locations

| Reused behavior at d0df9ca | File:line | Required v2 addition; not a claim it is installed |
|---|---|---|
| Separate plugin/staging boundary | wp-content/plugins/cyberdat-content/cyberdat-content.php:10–13 | Register separate v2 routes only after authorization; keep guard |
| Worker TLS/header hash auth | includes/api.php:3–9 | Per-key expiry/revoke/scope and dedicated Basic account |
| Strict request keys/dispatch/rate | includes/api.php:11–23 | Five versioned path wrappers, schema/error contracts; v1 stays POST /worker |
| InnoDB/unique jobs, versions, submissions | includes/store.php:8,12–18,19–27 | Additive snapshot/execution/ack metadata; no destructive replacement |
| Capability/nonce/revision human decisions | includes/admin.php:3–13; includes/store.php:29–30 | Preserve approval boundary; no worker transition to approved |
| Expiry recovery, lease token/worker checks | includes/store.php:31–40 | Attempt fences, one lease, pause/drain and exact commit/revoke ordering |
| Complete/idempotency/quality | includes/store.php:41–46; includes/contracts.php:25–36 | Durable ack independent of current lease; real documents/provenance and dual facts |
| Brief/2 and scopes | includes/contracts.php:18–22; includes/evidence.php:69–97 | Explicit derived brief, immutable validated ledger; do not reuse mock TEST bypass |
| Evidence snapshot/source freshness | includes/enrichment-store.php:65–68; includes/research.php:8,20–26 | Pin enrichment/brief once; recheck at claim+complete, no silent newer snapshot |
| PC mock transport/spool | worker/content/worker.py:25–62,76–109 | Replace mock adapter only in new client; existing rejects real model jobs |

All `includes/` rows are relative to wp-content/plugins/cyberdat-content/. Current claim restricts is_test=1 (store.php:35–37) and quality requires mock (contracts.php:28). Real C2 must use separate v2 eligibility/quality, not remove these v1 safeguards. Additive execution/block metadata is needed; existing four queue tables and two evidence tables do not already implement every v2 field. Document sections project to a new versioned real document, never replace old document JSON. No general architecture rewrite or Research schema change is implied.

## Historical v2.0 joint-pilot plan — not batch-2 authorization

Use **24 actual human-selected cards**, within the owner's20–30 range:12 supported news and12 supported bounded vulnerability briefs, diverse publishers and evidence lengths. If24 genuinely sufficient cards are unavailable, stop as PARTIAL instead of bypassing gate or inventing data. Do not force paper/threat/AI deep analysis past the present gate. A separate wider-scope acceptance can follow improved evidence support.

1. Before real cards, both implementations pass all shared vectors, synthetic full cycle and isolated failure matrix. Owner provisions real model digests/worker identity; separately approved install has backup/rollback proof. No production or public publication.
2. Owner selects/approves evidence, reviews fact aliases and scope; freeze each snapshot/hash before claim. Log only card IDs/hashes/timings/checks, no raw card text in public evidence.
3. Run one worker, observe all24 cards without code/rule/expectation changes mid-pilot. If failures occur, preserve them; no replacing cards to improve the score. Normal expected gate rejection is not a generated-card success.
4. Success criteria:24/24 either accepted on first correct submission or explicitly reported failed with safe bounded recovery; **all24 must eventually produce valid drafts** under the fixed revision for full pilot PASS. Zero unsupported protected facts accepted by either side, zero leaked credentials/raw prompt uploads, zero new duplicates, zero unauthorized requests/execution/publication, exact model/input provenance and no corrupt/stale writes. Fallback only per policy. Any critical defect→FAIL/stop; do not silently auto-repair it.
5. Owner manually checks every draft against primary evidence, including names/relationships/dates/uncertainties. Require24/24 without factual error for full editorial PASS; membership PASS does not excuse false relationships. Record style/usability separately. Report median/max duration and tokens honestly;40–60s/article is an expectation from PC preparation, not a hard acceptance threshold or reason to weaken QC.
6. Include controlled synthetic disconnect/ack-replay/revoke/pause tests separately; do not destroy real work or alter live time. Confirm drafts remain Content-only, no WP publication. Report failures and PARTIAL honestly, then stop for owner's decision.

## Remaining operational inputs

No unresolved wire fields or arbitrary implementer choices are left for2.0. Before runtime, owner/operator must provide actual approved model digests, worker ID/credential delivery and permission to create the worker-only Basic account. VPS editorial-history retention beyond existing hard capacity remains an explicit future decision; this contract preserves history and stops safely at capacity. The owner-approved c2-facts/5 lexical/entity rules and c2-caps/2 must be implemented identically before the pilot; if the owner requires unlimited natural-language semantic guarantees, real generation must remain blocked. None of these inputs is fabricated here.


## v2.1 / batch-2 superseding work split — review only

The old 24-card pilot above is historical planning, not authorization for batch2. No new task, claim, model call or deployment follows automatically from this document. The owner/planner first review this contract.

Codex VPS: C2-only pre-freeze scoped evidence/audit, safe KEV/NVD links, bounded allowlisted vendor enrichment, pinned detector integration, recomputed gate/offsets/hashes, source-role attribution checks, schemas and all-field c2-facts/5. Reuse existing queue/transactions/auth/lease/idempotency and human approval. No Research collector or DB change, no Tools/theme/staging-safety modification. Any necessary runtime dependency/network permission requires a separately approved implementation/deployment plan.

Claude Code PC: 2.1/c2-facts/5 negotiation, new schema registry, lead + five-section explained template, mandatory prompt attribution, illustrative label with no new facts, complete field/binding validation, no browsing, honest references and notifications derived from the target (not every ledger entity). Preserve proven credentials/heartbeat/provenance/spool behavior.

Research/ChatGPT: optional separate future source-structure/metadata improvements only; never filter the shared Research index down to one article or alter collector schedules for C2. Owner reviews target associations, vendor-domain additions (notably www.drupal.org), both implementations, later installation and an explicitly sized next pilot. No dates/effort promise is inferred from old C2 estimates for the enrichment adapters.

Shared future acceptance: all290 facts, schema-positive/negative cases, both eight-message cycles/hashes, scope and retrieval decision tables; real detector parity on a pinned artifact; isolated source parsers/SSRF/redirect/timeout/size failures; multilingual/multi-CVE structured inputs; no foreign fact or annotation in ledger; exact source offsets and job hashes; no model-supplied evidence expansion; negative attribution and in_practice checks; old v1/C2 regressions. Real-source retrieval and article-quality acceptance remain UNVERIFIED in this documents-only task.

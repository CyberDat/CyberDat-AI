# Protocol2.2 / document3 — compatibility amendment

Contract-only successor to2.1 at49eb74d. No routes are enabled, credentials issued, snapshots migrated or runtime changed by this commit. ARTICLE-v3, FACT-CHECK-v6, CONTEXT-v1 and versioned v2.2 schemas are normative for newly frozen2.2 jobs. Old2.1 jobs/results keep their exact schemas, source roles, policy and decisions. Never upgrade a stored snapshot in place or send a document3 result for a2.1 lease.

## Transport/state remains the existing queue

Five canonical **POST** routes remain `/wp-json/cyberdat-content/v2/{claim,heartbeat,complete,fail,status}`. Header/body advertise **2.2**, worker facts capabilities include c2-facts/6, caps2, context_revisions=[c2-context/1], document_revisions=[3]. Updated response schemas are versioned2.2. Status is checked before claim; a peer without the full matching tuple stays WAITING/unsupported and does not infer schema compatibility from the shared URL. A future dual-version VPS may offer2.1 and2.2, but each request/job is validated under exactly its negotiated tuple, not a permissive union. This document does not authorize either runtime to enable it yet.

Version mismatch is426 UNSUPPORTED_PROTOCOL before document validation, with exact supported protocol/facts headers. Existing Basic Auth401 vs bad-worker403 semantics, HTTPS/TLS, no redirects/proxies, five-route scope, hash-only tokens,90-day expiry/revocation, worker no-approve/no-publish, request_id and durable idempotency are unchanged. Poll30–60s; lease180s, heartbeat45s, attempt deadline900s, max3 attempts; pause/drain and needs_human_review behavior unchanged. No Research/Map/state/schedule/ingestion change.

No existing HTTP/evidence/byte/depth/rate/model/generation allowance is increased. In particular max240000-byte job envelope and65000-byte complete request remain. Original UTF-8/JCS hashes, Unicode15.1 facts and same source/fragment/location bounds apply. Model names/digests, num_ctx/temperature/max-calls/time limits and existing generation token allowance are not changed here. The richer output must fit the supplied budget; length-finish/truncation is a controlled failure, never an accepted partial article. Worker implementation must measure whether real articles fit before a separately authorized pilot; increasing the token/byte budget requires a separate owner decision. No false token-duration benchmark is claimed by synthetic JSON byte counts.

## New immutable input

Before freeze, VPS completes the existing scope/enrichment/PID process, then loads and validates the matching approved context record. Ledger locations refer only to selected fragments (including approved context); metadata/URLs/audit text do not gain factual authority. Freeze context hashes/revision/source spans and article_support, recompute evidence_sha256 and input_sha256, then validate the entire actual job schema. Do not stop acceptance testing at HTTP/PID or an intermediate bulletin object. Old extractor wire revision remains c2-vendor-text/1.

Brief includes document_revision=3 and context_revision=c2-context/1. required_sections is the exact ordered array in the corresponding example cycle, not an arbitrary worker-selected outline. Universal headline/dek/TLDR/fact-card/cover fields are always required by document schema. Only news is enabled by2.2; old bounded-analysis types retain their old contracts and are not silently relabeled.

Both full eight-message synthetic cycles are normative. Their source/commit/model/lease data are explicitly synthetic and are not real credentials, an existing context release commit or a claim that a real vulnerability was checked. The `hashes.result_sha256` entry is review metadata outside the complete request; the result hash is derived by the implementation, not a new unrecognized envelope field.

Accepted result persists the v3 document, provenance and independent server checks; local_checks now attests article_structure_valid, citations_valid, context_scope_valid, style_valid and style_policy=c2-style/1 in addition to old checks. Those flags never authorize an invalid result. Rejected body/prompt/raw response is not stored. Error codes in FACT-CHECK-v6 are machine-readable422 failures; clients use the existing bounded fail/lease recovery semantics.

## Rendering and approval

Future VPS renderer displays escaped headline/lead/TLDR, source-grounded attack sequence, literal version table, checks, unchecked checklist, bounded unknowns, fact card and About. [n] links resolve only to validated sources; context has a labelled local reference, no fake external URL. Cover is short checked text plus a permitted layout hint, not a generated image, raw HTML or remote asset. WordPress preview remains draft-only, capability+nonce guarded and worker-inaccessible. No automatic publication/category/menu/theme changes are granted by this contract.

## Rollout boundary

Implementation needs separate VPS and worker branches/tasks, matching reference/vector results, full native freeze/claim/complete/preview tests, old regressions and independent cross-language comparison. Installation, context packaging into the runtime, approved release commit pinning, queue reopening, real generation and pilot size each require the owner's later authorization. Current staging queue/worker and accepted draft history remain untouched.

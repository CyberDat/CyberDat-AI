# Implementation split for C2 v3.1 (no implementation authorized here)

## Codex / VPS

1. Admission assessor and versioned product/source registries; reviewed lineage/provenance, reason/basis UI, article/card downgrade and relevant fragment support; pass cwes and related_cve. Preserve old immutable snapshots/renderers. Estimate3–4engineering days.
2. Enrichment adapters for expanded sources, exact-host/path permissions, unchanged robots/PID/time/size/SSRF controls and honest link_only fallbacks. Fixtures per source family, publisher independence and source-role enforcement. Estimate3–5days; live accessibility may require later owner decisions, never bypass controls.
3. Document4/facts7/context2 schemas, immutable release trust, all-leaf checks/CP bindings, article renderer and related TI links. why_it_matters/admission display, consistent old previews. Estimate2–3days.
4. Private image API, scoped auth and future staging Basic Auth route change, bounded decode/re-encode, file reservation/quotas/locking, transactional manifests, retries/revocation, private preview/selection and atomic no-image approval guard. Estimate4–6days.
5. Migrations only if implementation needs persistence; idempotent schema/restore plan; staging backup, owner-approved install and security/integration tests. Estimate2–3days.

Total VPS14–21engineering days, excluding owner review/waiting/live API outages. Can be reduced after inspecting current implementation, not by skipping image security. No Research ingestion/storage/checkpoint/timer, Content auto-publication, theme installation or global outbound exception is authorized by this contract task.

## Claude Code / PC worker (future separate task)

1. Protocol2.3 capability negotiation, updated shared schemas/reference vectors, context release pin and facts7 all-leaf checks; retain old job support. Estimate1–2days.
2. Article/card templates including why_it_matters, depth from supported material, cwes/related_cve, researcher attack roles; no invented filler, cloud actions or context-specific CVE claims. Estimate2–3days.
3. Owner-approved local image generator integration;3–4scene variants paired sizes, metadata-free export/hash, allowed alt/caption/style, separate prepare/upload/commit/status with idempotent recovery and scopes; no VPS-to-PC callbacks. Estimate3–4days.
4. Test suite, worker/n8n/notification state for valid text awaiting images, revoked tokens, quota/timeouts and manual editor selection. Estimate1–2days.

Total worker7–11engineering days, excluding model/image-generation throughput evaluation. Heavy generation stays on PC; no image model, engine or API provider is selected by this contract.

## Mandatory acceptance before any future pilot

Both sides: all historic vectors plus all new schemas, policy cases, context integrity, PNG/WebP MIME/metadata/dimensions, noimageapproval and completed text+image cycle. Independently compare worker/server verdicts, including negative cases; version mismatch must refuse new lease. Check fact bindings in why_it_matters/related_cve and no vendor/context-only CWE. Context command and private scene must never execute or become article facts.

VPS integration: real nonce/editor/worker capability tests; missing image blocks approval; no queue/worker path can publish; image publicly inaccessible before publication; selected stale-version pair cannot approve; no duplicates on retry; crash during write/commit and concurrent select/reject/cleanup safe; revoked key effective during upload; decoder/resource/quota limits and 429+Retry-After; wrong MIME/metadata/polyglot/animation/truncation/hash rejected; all limits measured before allocation; independent sources cannot be forged by worker. Parser fixtures from each actual source family and no-network unit tests. Future live source probes need explicit scope and preserve safety/robots/PID.

Worker: local facts7 independent of server; only declared model/digest; existing raw prompt retention stays PC-only30d; no factual alt; no scene/prompt in Telegram; paired image size/hash/metadata checks before upload; recover from prepare token rotation and expired batch without redoing completed text. n8n must not accidentally approve/publish or claim extra jobs while images are pending.

Joint future pilot:20–30owner-approved diverse topics, including CVE/KEV, incident, campaign and research; real evidence independence documented. Include card downgrades (one original source, missing action/depth), Microsoft managed-service unknown action, Drupal/XO/Exchange context and no-context subject. Require100% worker/server decision agreement, zero unsupported facts/role violations, zero public drafts/images, no approval without selected sanitized current pair, no extra claims/duplicates or changes to Research/Map. Measure reason/card counts, false refusals, text and image latency, storage per article, failures/retries and editor usability. Report factual quality and readability separately; a lexical PASS is not proof every claim is true.

## Decisions and installation permissions still needed

Owner reviews this contract before any code task. Future installation needs separately approved migrations/private disk budget/route-scope and staging-safety exceptions (exact registry, code-context only), dependency review and verified backup/rollback. If estimated image quotas cannot fit available disk, stop for capacity decision. Image-generation engine/provider/style assets and operational cost are outside this contract; preserve cyber/ai_news section_style without picking a model. Borderline story significance/unknown lineage stays human. No current queue unpause or pilot authorized.

# C2 v2.1 — bounded vendor bulletin enrichment

Normative documentation only. Retrieval is a separate operator-approved C2 VPS enrichment step **before** topic selection/freeze. No HTTP request runs at page rendering, claim/complete, on the PC, or merely because a model/source requests one. This specification neither changes staging safety nor grants outbound network access; if the existing safety policy denies a fetch, record that failure and apply the narrower gate. Enabling any required exception is a separate owner-approved installation action.

## c2-vendor-domains/1

Initial exact lowercase ASCII hosts: `msrc.microsoft.com`, `drupal.org`, `docs.vates.tech`. Owner-controlled per-environment configuration, never supplied by a worker/source. No wildcard/subdomain inheritance, suffix matching, IDNA confusable conversion, credentials, non-443 port or non-HTTPS URL. Additions/removals require an explicit owner decision and new domain-policy revision in provenance. No private/reserved IP literal or host.

`www.drupal.org` is **not** implicitly `drupal.org`. Existing pilot references use www.drupal.org; they must remain link_only/rejected-for-retrieval under this initial exact list until the owner explicitly approves that host. No source URL rewrite or cross-host redirect bypass is permitted. This known host mismatch is an operational review item, not permission to extend the list.

Verify A and AAAA responses before every connection/redirect; all resolved addresses must pass the existing public-IP/SSRF policy. Pin the validated address for the connection while retaining exact TLS SNI and CA/hostname validation. No inherited proxy, local service or DNS-rebinding window. Minimum TLS1.2. Do not send Basic/worker tokens, cookies, vendor credentials or arbitrary headers to vendors. Redirect following is manual, HTTPS only, exact original host and at most two redirects; a different host (including www) is rejected even if separately allowlisted.

## Bounded request and extraction

- Connect timeout 5 seconds; total per-request timeout 15 seconds; total job enrichment wall budget 120 seconds. Maximum 6 HTTP attempts per job, including robots, redirects and failed requests; maximum 3 distinct bulletin URLs. Minimum 5 seconds between outgoing requests, reuse existing C2 enrichment/Research mutual-exclusion protections without changing Research's limiter/schedule. No concurrent fan-out or unlimited retry.
- Existing robots/usage checks remain required. Unavailable/denied robots is not implicit permission. Budgets include those checks. Follow Retry-After with existing bounded retry/backoff; do not reset attempts or make one job block unrelated work.
- Request identity content encoding; maximum 2 MiB response bytes (robots maximum 256 KiB), header budget 32 KiB. Stop at the boundary, do not claim a clipped response complete. Reject compressed/unexpected content encodings and authentication/challenge/CAPTCHA/login/error pages even on HTTP200.
- Accept text/html or explicitly supported JSON advisory content only. XML DTD/entities and executable formats are rejected; never run JavaScript, open a browser, evaluate user regex, execute embedded content or use a model to extract a page. For MSRC, an empty JavaScript shell is TEXT_UNAVAILABLE; do not invent content or discover another API endpoint automatically.
- Extract the bulletin's article/advisory fields using a source-specific bounded parser; strip active/non-content elements, retain paragraph/list/heading boundaries and source locators. Maximum 64,000 Unicode code points of extracted bulletin text. Hitting a limit, missing article/identity fields or uncertain completeness makes this retrieval ineligible for news_explained. Selected fragments retain their 12,000-character per-fragment, 200-total/30-per-source and existing response/job byte limits. No timeout or size-limit increase is implied.
- Verify target CVE/product/advisory identity against original text and approved link lineage; a matching host alone is insufficient. Do not conflate an unrelated advisory or a generic product support page with a primary bulletin.
- Persist safe provenance: original/final URL, retrieved_at, original response byte SHA256, extracted-text UTF-8 SHA256, extractor and domain-policy revisions, completeness status, then selection lineage. A content SHA identifies bytes, not source truth. Raw secret-bearing text is never persisted unredacted. Preserve original hashes and redaction metadata without storing the secret.

## Exact Prompt Injection Detector boundary

Use the approved **pure detector engine** from commit `1c4b6caecc9da2cb2b2858091be586672ae41928`, path `wp-content/themes/cyberdat/assets/js/prompt-injection-detector/engine.js`:

- Engine 1.0.5; embedded rules revision 2026-11-14.1.
- Git blob `82626cc9cf0b335090f26374998e96b748c0da59`.
- Exact file SHA256 `05794e544b7a1185858afbae4d9d3945968c983f8dbaaafce16039f9fa226c8a`.

Rules are embedded in this file, not a fictitious external rules.json. The contract task read that GitHub artifact and verified its blob/file hashes; it did not alter or install the detector. A future VPS adapter must load a separately pinned, offline copy rather than depend on the mutable installed theme or scrape the browser UI. This does not authorize a new Node service or changes to the Tools code.

Order: validated HTTP response → inert text extraction → detector on **all extracted text and model-visible metadata** → topic selection → detector again on the final model-visible fragment set/assembly → gate → freeze → worker prompt. The second pass prevents selection/assembly from introducing an unchecked instruction. Do not scan only after inference. Check exact artifact hash, use analyze with the engine's full default detection options (normalizeNFKC=true, removeInvisible=true; no disabled groups), and retain safe engine/rules/hash/decision metadata. NFKC is the detector's private comparison only; facts still use Unicode15.1 NFC and exact source spans.

Conservative C2 acceptance: zero findings, no findingsTruncated, no engine exception/timeout/budget exhaustion. Any finding, including low severity, excludes that bulletin text with INJECTION_FINDING; failure/unavailable artifact yields DETECTOR_UNAVAILABLE. Do not pass detector `sanitized` output as a silently repaired primary source, ignore a finding because it resembles a quote, or let a model/worker override the decision. Retain the safe original/selection audit and allow a legitimate narrower format if the remaining evidence supports it. A clear heuristic scan is **not proof** of absence of prompt injection; sources remain explicitly untrusted, tool/browsing/execution disabled and human review mandatory.

Each accepted vendor source carries vendor_bulletin provenance, including detector artifact/revision and clear/zero-findings. The fixture's clear metadata is synthetic; it is not a reported live scan. The server verifies this provenance against its own retrieval record, not worker assertions. The PC validates the frozen provenance and uses only the selected evidence; it never fetches a missing bulletin itself.

## Failures and gate

Safe audit reasons include URL_REJECTED, REDIRECT_LIMIT, HOST_NOT_ALLOWED, REDIRECT_HOST_CHANGED, SSRF_BLOCKED, ROBOTS_UNAVAILABLE, ROBOTS_DENIED, HTTP_ERROR, RETRY_PENDING, RESPONSE_TOO_LARGE, REQUEST_TIMEOUT, UNSUPPORTED_CONTENT, TEXT_UNAVAILABLE, SOURCE_IDENTITY_CONFLICT, SOURCE_TRUNCATED, INJECTION_FINDING and DETECTOR_UNAVAILABLE. Do not log full URLs with sensitive query parameters, bodies, victims/private source text or exception traces. The old approved source/backoff mechanism remains authoritative; this document does not run or bypass it.

An unsuccessful retrieval remains a reference link with an honest state. It supplies no source text or ledger facts. Re-evaluate the gate; use news_brief if independently supported, otherwise block. HTTP200, a link, a PDF name, a digest or a fresh fetched_at alone never satisfies news_explained.

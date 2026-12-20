# Automatic CVE identity and bulletin grouping — release c2-bulletin-identity-20261219.1

Owner decision: 19 December 2026. Runtime identity policy is `c2-product-identity/1`, alias audit `c2-product-aliases/1`. Normative files: `schemas/content-agent-c2/identity/` and `v2.5/`. Existing 2.4/document5/c2-facts12 snapshots and editorial decisions remain immutable and supported.

## Identity

For the exact target CVE, inspect active official CISA KEV (`cisa_original.cveID`, `vendorProject`, `product`) and stored official NVD CPE applicability. A feed's title, discovery stream, popular-products list or a different CVE cannot establish identity. Popular-products is used only for the existing CVSS9+ Blueprint admission criterion. Two records of the same CVE are one subject, not two independent reports.

Only exact NFC/casefold/whitespace normalization is automatic; CPE underscores decode to spaces. No fuzzy matching, acronym expansion, word similarity or substring identity. Existing owner-approved product/context equivalences retain their contract file hash, locator and revision. Missing CPE does not invalidate a valid KEV anchor; malformed applicability, a rejected CVE, inconsistent authorities, multiple products or a component conflicting with the product fail closed to a card. Negated/unsupported applicability is preserved in Research but not interpreted as positive identity.

Research's additive `cyberdat-nvd-applicability/1` field preserves the NVD configurations tree, AND/OR conditions, vulnerable flags and version bounds, official API URL, record/configuration JSON SHA256 and NVD modification time. Absence of configurations preserves the old projection byte-for-byte; no CPE is manufactured or historical Research row rewritten by installation. Resource limits yield an explicit unusable annotation rather than breaking unrelated ingestion.

## Automatic alias registry

Unambiguous authoritative identities are recorded automatically. Aliases from KEV, decoded CPE and exact literal names in the retrieved vendor bulletin carry authority, source/record, locator, SHA256, extractor/policy revision and timestamp. A bulletin may add a literal alias only for an already anchored product; it cannot invent a new product identity. Full vendor+product strings are bound only where they actually occur in the selected evidence.

The private registry keeps current aliases plus a versioned append-only audit. Re-observing identical proof is idempotent. Current proof lists are bounded; older versions remain in the audit. Owner review is required only for disputed identities. Admin+nonce, current evidence hash/revision, a proven candidate and a reason are mandatory; workers cannot write aliases or resolve disputes. A later source change invalidates the old dispute resolution. No per-news manual approval of ordinary aliases is required.

## One bulletin, one product, one assignment

Group only the same exact approved HTTPS vendor advisory URL and one confirmed canonical product. Never group a vendor home page, monthly index or unrelated reports by vendor name alone. All members must have an unambiguous product identity. A member with multiple products remains a card until its dispute is explicitly resolved; a common name in other members does not override this rule.

Every included CVE requires an explicit product+CVE passage in the fetched, PID-checked vendor bulletin and a frozen source/fragment binding. Missing pairs cannot be guessed from KEV membership. Exclude other products/CVEs from the selected snapshot. Duplicate Research records for one CVE collapse. The group is limited to 8 distinct CVEs; one group consumes one daily slot. Its representative Research item and all member hashes are frozen. Any member rejection/source change invalidates freshness. Deduplication covers both bulletin/product and each member CVE/product for 14 days. The global maximum remains 6 new assignments per Berlin day.

A different authoritative product on the same bulletin forms a separate subject only after its own identity and scope are certain. Uncertain fragments remain excluded with an audit reason. All ordinary Blueprint, independent-organization, sufficiency, PID, citation, role, fact and manual-approval gates still apply.

## Wire profile 2.5 / document6 / c2-facts13

The existing routes, authentication, heartbeat, lease, retry, validate, illustration profiles and rate limits are inherited from 2.4. No new worker privileges. `X-CyberDat-Protocol: 2.5` and request/capability protocol `2.5`, facts `c2-facts/13`, document revision `6`, context `c2-context/2` are required. Old 2.4 workers never claim a 2.5 job.

2.5 can describe one CVE or a bulletin group. Brief and document carry sorted unique `covered_cves` (1–8), identical to `snapshot.bulletin_group.cves`. The primary CVE is the first element. The existing typed target remains a single product/vendor; all article/scenario/fact predicates are inherited. New `bulletin_group` binds group key, exact bulletin URL/body hash, product key, member Research/source hashes and per-CVE vendor source/fragment pairs. Document cover/title still refer to the product. The server renders the complete covered CVE list as code-derived facts; prose cannot invent CVE/number/version facts.

`bulletin_group_sha256` is SHA256(exact advisory URL + NUL + normalized product key). `product_sha256` is SHA256(normalized vendor + NUL + normalized product). Fragment bindings must cover every member and may contain no undeclared CVE. Source policy is `c2-source-domains/3`; legacy 2.4 schemas, sources and snapshots keep their old revision. `group_reference.py` checks the new group predicates and delegates inherited document rules to the unchanged 2.4 story reference. Native full-freeze tests additionally rederive the inherited snapshot support.

Worker implementation is a separate task: import this contract, negotiate 2.5, preserve group provenance, emit document6/covered_cves and use the same reference decisions. The VPS installation does not update or restart the PC/n8n.

## Narrow retrieval and audit

The reviewed source catalog adds only the official PSIRT endpoints needed by this batch: `www.mitel.com/support/security-advisories/`, `trust.barracuda.com/security/`, `support.pingidentity.com/s/article/`, `security-advisory.acronis.com/advisories/`. Existing approved sources retain their roles. Enabling source IDs is a separate audited operator setting. A URL found in evidence never adds itself to the allowlist.

Staging egress permits only the installed C2 transport through native `c2 enrich`, `c2 auto tick`, `c2 auto assess`, tagged HTTPS GETs, exact approved hosts/paths and robots.txt. Other code/commands/HTTP/private IP/foreign-host redirects remain blocked. RFC9309 robots, request/byte/time limits, DNS pinning and PID remain mandatory.

A private 0700 cache holds successful responses for at most 1 hour (100 files, 64 MiB total). A cache hit rechecks current URL admission and reruns extraction, PID, scope and sufficiency; it preserves the original retrieval timestamp/hash. No failed/denied response is a successful cached bulletin. The cache prevents repeated network collection of a shared bulletin and does not reset cumulative HTTP admission. Audited `auto assess --research=<id>` performs full compilation/schema checks without creating a job/version, changing an editor decision or publishing; actual network requests remain in the HTTP audit. Full source bodies stay private and are never committed to the public repository.

Infrastructure errors remain system_error with fixed safe diagnostic codes and deployment metadata, not content rejection. A mid-cycle PID/cache infrastructure failure exempts that enrichment attempt through a new audit entry; old history and HTTP counts remain intact. Notification dedup/recovery and quiet hours are defined by AUTO-IMPORT-OPS.md.

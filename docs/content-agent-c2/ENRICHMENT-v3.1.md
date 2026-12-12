# c2-source-domains/1 — expanded retrieval and attribution

Normative registry: schemas/content-agent-c2/v2.3/source-domains.json. Initial owner approval covers listed vendor PSIRTs, government/CERT and named researcher publishers. `popular-products.json` is separate from network authorization. No wildcard or arbitrary discovered host is allowed. Catalog URLs identify publisher provenance, not proof of live retrieval. Source-specific parsers must be implemented/tested before claiming full-text support; login walls, unsupported formats and JS shells remain link_only with reason.

Exact hosts and path prefixes are in the registry for Microsoft MSRC, Drupal, Vates, Cisco, Fortinet, Palo Alto Networks, Ivanti, Broadcom/VMware, Citrix, Apple, Google Chrome/Android/Cloud, Mozilla, Atlassian, CISA, CERT-EU, BSI, NCSC UK, Rapid7, watchTowr, Horizon3.ai, GTIG/Mandiant, Unit42, Talos, Microsoft TI, Check Point Research and ESET. The original five approved vendor hosts remain. For several providers separate publisher roles share an independence_group; this is intentional.

Keep all existing safety constraints: HTTPS only, exact ASCII hostname after safe URL parsing, no userinfo, no non-443 port, no ambiguous encoded slash/dot/backslash or traversal, DNS resolves exclusively to public routable addresses, connect to validated addresses to prevent rebinding, certificate verification, no cross-host redirects (even to another allowed host), no credentials/API keys in URL, HTML/text/MSRC JSON parsers only. Unlisted CDN, API, attachment/PDF or alternate-language hosts need owner revision; never add a host because a redirect asks for it.

Limits stay unchanged: 2 MiB response, 15 s HTTP, 5 s connect/DNS, at most six HTTP attempts per job including robots and retries/redirects, >=5 s spacing per host, 120 s total enrichment budget including waiting, at most 30 selected fragments/source. Work must stop with a machine-readable cause before exceeding any budget, never silently truncate a vendor table or fabricate completeness. A broad allowlist does not authorize fetching every provider for one job.

Robots remains RFC 9309 as owner decided: 2xx obey parser rules; any 4xx including 403/404 imposes no restrictions; 5xx/network/timeout disallows this attempt and uses existing backoff. Crawl-delay is honored by waiting within remaining 120 s total budget; otherwise ROBOTS_CRAWL_DELAY_EXCEEDS_BUDGET. No retry/backoff override. Disallow/failed fetch stays link_only/rejected with cause.

All retrieved text remains untrusted. Source-specific DOM extraction is followed by the pinned existing Prompt Injection Detector before model input/ledger construction. Keep artifact SHA/version/rules from existing contract detector schema. Decorative Vates a.hash-link removal is the only existing narrow invisible-character exception; other invisible instructions still reach PID. Drupal node-sa and product normalization, official MSRC CVRF/CSAF selection, MSRC RSS fallback and link-only JS shell policy remain. New researcher/CERT text uses the same detector, not a weaker pass-through. Full source audit stays separate from selected evidence.

## Authority by claim

| Claim | Allowed selected full-text role |
|---|---|
| exploitation / known exploited | cisa_kev, vendor_advisory, cert_advisory; statement must be explicit, not inferred from severity |
| attack_mechanism / attack_steps | registered researcher original report; no model scenario |
| affected_versions / fix / workaround | vendor_advisory only |
| cwe_identity in key facts | cisa_kev or nvd only |
| vulnerability_description / specific impact | nvd, vendor_advisory, cert_advisory, researcher with explicit supported claim |
| generic product_context / how_to_check | approved context within scope; vendor instructions for concrete checks |

A researcher cannot establish a fix by quoting a vendor without retrieving/including vendor evidence. A vendor bulletin cannot be relabeled researcher merely to supply attack steps. A source may be registered for separate roles only through an explicit registry revision; its publisher still counts once for independence. Role authority alone is insufficient: each paragraph marker resolves to selected fragments and exact claim-support units; CP bindings cover every protected atom.

## Publisher provenance links

Each registry row contains an official catalog URL; these are source attribution links for registry review. Examples: [Cisco PSIRT](https://sec.cloudapps.cisco.com/security/center/publicationListing.x), [Fortinet PSIRT](https://www.fortiguard.com/psirt), [PAN advisories](https://security.paloaltonetworks.com/), [Apple security releases](https://support.apple.com/en-us/100100), [Mozilla advisories](https://www.mozilla.org/en-US/security/advisories/), [CERT-EU](https://cert.europa.eu/publications/security-advisories/), [NCSC UK](https://www.ncsc.gov.uk/section/keep-up-to-date/reports-advisories), [GTIG](https://cloud.google.com/blog/topics/threat-intelligence/). Offline contract tests make no outbound request and do not claim these publishers have passed live enrichment.

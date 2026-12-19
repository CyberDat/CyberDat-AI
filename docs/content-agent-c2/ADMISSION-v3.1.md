# c2-admission/1 — article versus card

## Required assessment

The server records an immutable assessment at creation, plus the exact source/fragment/locator for each reason. The worker cannot provide or override eligibility. UI must show article/card/editor_review, reason_codes, downgrade_codes and the contributing sources. Admission evidence is topic selected and PID-cleared. Scores and source roles are not inferred from a URL, a model assertion or a headline.

Reasons, in deterministic priority order (record all that apply):

| Code | Evidence required |
|---|---|
| KEV | Exact primary CVE in official CISA KEV, original fields with locator; not a secondary story mentioning KEV |
| ZERO_DAY | Vendor/CERT or registered original researcher explicitly reports exploitation before a fix or before disclosure; exact claim/date relation reviewed. An unpatched bug alone does not qualify |
| CVSS9_POPULAR_PRODUCT | Official NVD/vendor base CVSS numeric score 9.0–10.0, version/vector saved; canonical vendor + product alias in popular-products.json |
| INCIDENT | Official victim/CERT account or original registered research describing an actual incident and scope; hypothetical attack does not qualify |
| CAMPAIGN_OR_NEW_MALWARE | Registered original research/CERT describing a named campaign or new malware and observed evidence; generic threat speculation does not qualify |
| IMPORTANT_RESEARCH | Editor-reviewed original work with concrete security relevance, evidence and reader consequences; save editor's justification, not model importance ranking |

Popular-products.json is a versioned editorial priority list, not a factual popularity claim. Product matching is NFC casefold of a full alias plus canonical vendor ID, never substring. Additions require a new policy revision and owner decision. CVSS 9 for an unknown product does not independently admit an article; another reason may still qualify it.

## Independence is reporting independence

Every source has server-asserted origin: registry_entry, independence_group, stable report_id, original_reporting boolean, reviewed boolean, derived_from_report_ids. Registry groups are controlling publishers, not hosts. Microsoft MSRC + Microsoft TI, Cisco PSIRT + Talos, Google + Mandiant, PAN + Unit42 each count at most once. Same report at two URLs counts once. Syndicated/translated/reprinted/derived summaries count zero additional sources, even on a different publisher. NVD copying a vendor's report does not count as a second original report. CISA KEV may count as independent evidence of observed exploitation only if its own official assessment contributes an independent fact; inclusion is reviewed, not automatic merely because KEV and NVD are present. CyberDat context, URL-only records and truncated/unverified text never count.

At least two independent original reports from distinct publisher groups are needed. Compare unique report IDs AND distinct groups; exclude reports with derived_from_report_ids for counting, retain them as supplementary evidence. Reviewer signs the lineage; unknown lineage is not presumed independent. Registration of a trusted domain grants retrieval/role permission, not truth or independence.

## Mandatory material and downgrade

Even a KEV reason requires supported units for why_it_matters, how_to_check and what_to_do plus two meaningful what_happened paragraphs. Context can supply generic why/check material, but not a CVE-specific action or impact. For a managed cloud product an explicitly audited absence of customer-action guidance supports the existing honest unknown-action template; it never becomes a patch instruction.

Output `admission.schema.json` stores policy, decision, ordered reason_codes, downgrade_codes, counted independent_report_ids, support IDs for why/check/action, locator-backed basis, popular_products_policy and reviewed_by_editor. A support ID resolves to the corresponding frozen article_support entry; each referenced fragment exists and supports the stated purpose. The same assessment is hashed into brief and snapshot. Server recomputes before freeze.

| Condition | Decision / downgrade code |
|---|---|
| No qualifying reason | card / NO_REASON |
| Fewer than two independent original reports | card / INSUFFICIENT_INDEPENDENT_SOURCES |
| Required material missing | card / MISSING_WHY, MISSING_CHECK, MISSING_ACTION as applicable |
| Fewer than two supported information units | card / INSUFFICIENT_DEPTH |
| Otherwise eligible but borderline significance/scope | editor_review / EDITOR_REVIEW_REQUIRED; no automatic claim until decision |
| All gates satisfied | article; news_explained |

Editor may resolve borderline judgement with an audited decision. Editor cannot override minimum independence, source completeness, PID, facts, role restrictions or image approval gate. If any hard downgrade remains, output stays card. A card itself still needs valid evidence under existing sufficiency rules; article downgrade is not permission to generate unsupported text.

Automatic server assessment exception: see [AUTO-IMPORT.md](AUTO-IMPORT.md), c2-auto-import/1. This does not alter historical human-reviewed plans.

# C2 v3.1 — editorial article and private illustration contract

Owner decisions: 11–12 December 2026. Parent: bf540272. This revision is a contract, schemas and offline review vectors; it installs nothing. Normative words MUST/MUST NOT express interoperability requirements.

## Authority and compatibility

For new work this document and ADMISSION-v3.1.md, ENRICHMENT-v3.1.md, ILLUSTRATIONS-v3.1.md, FACTS7-REVIEW.md and WORK-SPLIT-v31.md override only explicitly changed clauses. PROTOCOL-v2.md, PROTOCOL-v2.2.md, ENRICHMENT-v2.1.md, EVIDENCE-v2.1.md, FACT-CHECK.md, FACT-CHECK-v6.md, ARTICLE-v3.md and their existing invariants otherwise apply. `schemas/content-agent-c2/v2.3/versions.json` is the machine-readable version set. Schema references resolve locally, never over the network.

| Item | New value |
|---|---|
| Wire protocol | 2.3, same `/wp-json/cyberdat-content/v2` namespace |
| Document | cyberdat-content-document/4 |
| Fact policy / caps | c2-facts/7 / c2-caps/2 (caps unchanged) |
| Context | c2-context/2 |
| Style / article support | c2-style/2 / c2-article-support/2 |
| Editorial admission / product priority | c2-admission/1 / c2-popular-products/1 |
| Enrichment sources | c2-source-domains/1 |
| Illustrations / alt | c2-illustrations/1 / c2-alt/1 |


Protocol 2.2/document 3 remain immutable historical formats. Existing snapshots, versions and previews MUST NOT be rewritten. A worker advertises the exact new version set before claiming new jobs. Mismatch produces existing 426 `UNSUPPORTED_PROTOCOL`/policy incompatibility response, no lease or attempt consumed. Old jobs use their pinned old validator/renderer. A new validator is not applied retroactively to old drafts. The context release is `c2-context/2@2026-12-12.1`, not a Git commit.

## Freeze and admission order

1. Human-approved Research scope is input only; no Research state or ingestion is changed by this contract.
2. Select topic fragments, structured arrays and references under the existing scope policy; retain original unfiltered text in separate audit storage, never the fact ledger.
3. Enrich only permitted URLs; enforce unchanged HTTP, robots, PID, completeness, time and size controls. Link-only URLs cannot establish a fact or independent source.
4. Review source ownership, original reporting lineage, topic and the admission basis. Build support units with source/fragment locators. Compute admission deterministically before creating the job; save it in job metadata and frozen brief/snapshot. Editor sees reasons and downgrade reasons.
5. Add approved relevant context, freeze ledger including full overlapping product aliases and KEV/NVD CWE atoms, recompute CP offsets, JCS hashes and sufficiency. A registry/context mismatch fails freeze, rather than silently using synthetic data.
6. Freeze allowed format and supported sections. `news_explained` is an article; `news_brief` is a card. Admission to article is necessary; valid vendor version evidence is additionally required for an affected table. A short card is an explicit editorial outcome, not a failed article.
7. Complete validates text independently of worker assertions, then image production/upload happens in a separate phase. Approval requires editor-selected image pair, but does not publish.

No numerical length threshold can compensate for insufficient evidence. No model is asked to invent a patch, exploitation, attack sequence or product behaviour to fill a section.

## Document fields and support

All document/3 fields survive subject to the following changes. `why_it_matters` is required: 1–2 paragraphs, each 60–1600 Unicode code points for cards, 100–1600 for articles. It explains a reader consequence already supported by selected facts and relevant approved context. Context can explain generic product importance, never the impact of the particular CVE.

Articles require 2–3 `what_happened` paragraphs of 120–1600 code points each, with two distinct supported information units. A paragraph is one array item, not two copies or a newline trick. If evidence cannot sustain that depth, admission downgrades to a card (one concise paragraph). Minimums do not license padding, speculation or repeated sentences. Existing headline <=110, three TLDR items, cover limits, no empty phrases, `imagine`, supplier wording or active HTML remain.

`related_cve` is a required unique array of 0–20 canonical CVE IDs. For a CVE topic it contains exactly the primary CVE; for non-CVE topics it contains only explicitly scoped CVEs with frozen ledger locations. Each occurrence, including this field and `key_facts.cwe`, has CP binding and source attribution. It is not a free tag list or permission to include unrelated CVEs from a roundup. Future VPS rendering links local CVE cards to approved articles and back; a related link grants no access to a private draft.

`brief.cwes` and `snapshot.cwes` are identical, unique ordered CWE atoms from topic-selected CISA KEV/NVD ledger locations (ledger order, first occurrence). `document.key_facts.cwe` MUST equal this array. Missing CWE yields `[]`, never guessed from description; vendor-only/context-only CWE does not qualify. Existing protected atom and CP binding rules apply.

A `topic` fixes kind (`cve`, `incident`, `campaign`, `research`), nullable primary CVE, product/vendor, stable editorial subject key. A CVE topic requires CVE/product/vendor. Non-CVE work must not fabricate a CVE: key_facts.cve is null, version cells/fixed_in null unless supported, about_product may describe the scoped product using source evidence if no approved context exists. Context is optional for subjects with no approved record. Server still pins the approved release manifest. Old CVE-only scope fields may be null for non-CVE topics, but topic selection/audit and all sufficiency rules remain mandatory.

Attack steps are optional for articles lacking three documented steps; if present they retain 3–5 steps, each attributed to a registered researcher original report. They cannot be manufactured to satisfy the article layout. Affected table is optional without applicable versions; if present each cell is literal vendor bulletin evidence. UI labels omitted tables/steps as not stated, rather than implying no impact. For cloud fixes the existing honest Microsoft template remains, never generic patch advice invented from context.

## Protocol invariants and transition table

The five existing POST routes claim/heartbeat/complete/fail/status keep their semantics, authorization, error envelope, body caps, token expiry, 180-second lease, heartbeat every 45 seconds, maximum 900-second attempt deadline and three attempts. Expired leases are reaped before eligibility is evaluated by claim, even with no queued candidate. Reaping never reclaims a valid live lease or changes a completed result. Exhaustion is queued + needs_human_review and not claim-eligible. Status is read-only. Complete/fail idempotency receipts and rejected-text non-storage remain.

| Phase | Result | Who may act |
|---|---|---|
| Freeze article/card | queued, frozen admission shown | editorial operator |
| Claim / lease | processing | scoped worker |
| Invalid text | existing retry/human-review handling; no rejected text saved | independent server check |
| Valid text complete | draft_ready; lease closed; image state missing | worker + server |
| Image upload | draft_ready/in_review, private batch prepared/uploading/ready | separately scoped worker |
| Image selection | in_review, selected immutable pair tied to draft version | editor/admin + nonce |
| Approval | approved editorial state, still unpublished | editor/admin; image/fact gates checked atomically |
| Rejection/deletion | existing preview trash; private images tombstoned for retention | editorial operator |

Cards also require an image for approval under this owner decision. Worker is never given approval, publication, WordPress draft creation, category or image-selection capability. No route auto-publishes or changes a post to publish/scheduled. New image routes require future owner-approved installation/auth-scope updates; this contract does not enable them.

## Additive release.4

See GUARDRAILS-v3.1.md for normative validate, system_error, shared runtime limits, complete field-sensitive attribution matrix and the bounded synthetic VPS canary. Its rules supersede earlier implementation-specific role restrictions; protocol2.3, document4 and lexical decisions are retained.

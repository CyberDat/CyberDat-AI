# Story release c2-story-20261214.1

Normative additive profile: protocol **2.4**, document **5**, fact policy **c2-facts/8**, unchanged caps **c2-caps/2** and immutable context package **c2-context/2@2026-12-12.1**. Existing 2.1/2.2/2.3 inputs, versions, renderers, approvals and publication holds are not rewritten. This release authorizes neither installation, queue changes, model execution nor publication.

## Document and editorial boundary

The model submits `hook`, `what_it_is`, `what_happened`, `how_attack_works`, `what_this_means`, `what_to_do`, `unknowns`, `sources`, `attributions`, `fact_bindings`, `cover`. The body order is fixed by `story-policy.json`. Arrays contain `{kind, text}` paragraphs. what_it_is is explainer; what_happened/what_to_do/unknowns are fact paragraphs; how_attack_works may contain both. Hook is factual and cited. Scenario is a distinct structured object. Cover remains inert text and is never an evidence source.

600–900 Unicode words, including hook and scenario, excluding cover, citation numbers and generated fact-table cells. Word boundaries are the regular expression in the reference implementation; hyphenated/apostrophe words count together. No padding is allowed to manufacture sufficient evidence. The synthetic example uses repeated explanatory paragraphs only to exercise boundaries; it is not an editorial quality example.

Explainers contain no source markers, attributions, numeric/date/version/CVE atoms, or company/group/product names other than the exact target product. Ordinary lower-case language follows facts7; the inherited Unicode atom scanner still rejects other protected facts and unknown names. A product name containing digits cannot be written literally in an explainer: use a plain explanation without that label. An explanation is not proof of an event.

## Frozen facts and placeholders

Only server-derived `evidence_snapshot.story_support` authorizes facts. Its derivation is verified before freeze and again before result acceptance. The model cannot submit a replacement facts object. Exact typed rows retain separate component/vulnerable/fixed cells from reviewed vendor excerpts; all cells must be literal in the selected vendor fragments. Model prose never supplies these values.

Allowed placeholders: `{{affected_table}}`, `{{kev_date}}`, `{{cve}}`, `{{cvss}}`, `{{cwe}}`. They are permitted only in fact paragraphs. The source role and fragment origins must also be attributed on that paragraph. Array blocks require every selected row/value origin, not merely one matching source. Scalar origins must agree on their canonical value; conflicting official dates/scores leave that slot unavailable. CWE values are compiled only from KEV/NVD ledger locations. A missing/null value is not replaced with the current date or an invented value. The renderer inserts escaped scalar values or a generated Vulnerable → Fixed table. A table block cannot appear in the hook. The expanded plain hook must remain 1–110 code points; WordPress titles/excerpts and cover prefills use that expanded text without citation syntax, never raw template braces. A model version-like token in any article/cover prose yields **VERSION_IN_PROSE**; other literal digits yield **NUMERIC_IN_PROSE**. Only citation markers are exempt from the digit ban. This prevents a model from placing the fixed release number in a vulnerable-version sentence; it does not certify that an upstream bulletin or a human-reviewed extraction plan is correct.

Fact binding offsets remain NFC Unicode code points in the original model paragraph. Placeholders and citation markers are masked with equal-length spaces before atom scanning. They cannot carry a fact binding. Every other protected atom needs exactly one valid ledger binding at an attributed source/fragment location. Never reconstruct offsets from rendered HTML.

## Scenario: consequences rather than invented incidents

`attack-consequences.json` is the closed, versioned map of attack types and allowed consequences. The frozen scoped evidence determines allowed attack types. Unknown types fail closed. No chain of consequences is inferred: authentication bypass does not automatically authorize remote code execution, card theft or a lateral movement claim.

The worker selects an allowed attack type and 1–3 distinct consequence IDs and submits the corresponding `text`. The text **must exactly equal** the contract scenario composer: opening, selected `An attacker could …` sentences, bridge, ending. It is 80–150 words, uses can/could, and explicitly distinguishes possibility from observed activity. The composer is supplied in both the Python reference and PHP implementation. This controlled sublanguage is intentional: unrestricted natural-language inference cannot enforce a closed consequence map by keyword matching. Other scenario text yields SCENARIO_TEXT_UNSUPPORTED, and an unlisted consequence yields **SCENARIO_CONSEQUENCE_DENIED**. `Imagine` is allowed only in this section; anywhere else it yields **STYLE_HYPOTHETICAL**. No assertion that attackers are already doing this can be inserted into the scenario. Factual exploitation prose needs an exploitation attribution with a permitted role and supporting passage.

## What [n] means

Each marker must resolve to the same frozen source and selected fragment IDs as its attribution. Roles come only from the contract attribution table; severity is an added NVD-only claim. The worker's statement that a citation is supported is not trusted.

For every factual paragraph and attribution: remove citation/placeholder syntax, NFC/casefold, tokenize Unicode words, remove only versioned stop words. At least half the distinct content words must appear in the selected fragments. Each factual sentence must likewise have at least half its content words in a source sentence of matching negative polarity (`not`, `never`, `no`). Claim-specific anchor stems must be present. All protected atoms must bind to those fragments. `critical` requires a severity attribution to NVD and an explicit NVD CVSS >=9.0. Vendor scores cannot satisfy that exception. A source containing a matching product name alone is insufficient to support a different assertion.

This is a deterministic conservative **support filter**, not a claim of complete semantic entailment or truth verification. Synonyms/complex negation can cause false rejections; logical implications and contradictory sources still require editorial review. quality.truth_verified remains false. Worker/VPS must reject rather than guess when this filter cannot establish the specified support. Split materially different claims into separate paragraphs.

## Warnings and common terms

Optional `result.warnings`: <=20 objects `{field, word, rule:"UNKNOWN_NAME", level:"warn"|"known"}`; word <=80 code points. Field must be a real prose field and contain the exact whole word. Digits, handles, whitespace, HTML, and names in the frozen entity ledger cannot use this exception. Facts, versions and missing evidence never become soft warnings.

The conservative eligibility rule for this release is **approved_common_terms_only**: a word must belong to the release's general technical terms or the owner-confirmed private common-term file frozen into this job. An unreviewed new word remains rejected. This is a declared interpretation pending the owner's optional clarification; the task did not provide a reliable classifier for an unseen company name. It must not be silently changed to accept arbitrary worker-provided names. Ordinary lowercase vocabulary is not restricted to this dictionary.

Accepted warnings are persisted with metadata and highlighted yellow using escaped text on the review screen. An owner-only nonce-protected Confirm term button verifies the exact saved version/hash/field/word and asks the owner to affirm that it is not a company/group/product. A separate owner policy screen permits adding a genuinely new common term after review. One private atomic JSON file contains revision, terms, selected source IDs and an audit journal; no PHP evaluation. It has a bounded size/count and refuses further changes when full. New approvals affect only future frozen jobs. Confirming a term never approves/publishes an article and cannot override a protected ledger name.

## Repair provenance

Up to **2** calls after the successful final plan/draft/verify group may have `stage=repair`, `role=repair`. All calls, including base/fallback calls, contain `role` equal to stage. Repair uses the declared accepted model/digest/parameters; it must not conceal retries, exceed token/context limits, or omit durations/tokens. A failed repair may precede the final successful repair and remains in telemetry; an accepted repaired result requires the last repair to be successful. No interleaving or extra verify calls disguised as repair is allowed. Maximum call count is 8; generation/lease budgets and fallback rules remain bounded. The server independently verifies the repaired document. It never invokes a model itself.

## Admission and preservation

Article admission requires >=2 reviewed original reporting groups, not URLs or feeds pointing to the same report. Inherited reviewed lineage, content_truncated=false, no derived report IDs and distinct publisher groups are required. Scoped support must exist for what_happened, attack mechanism and documented action; an allowed attack type must also be derived. Mechanism roles remain those of the contract (researcher), fixes remain vendor-only. Missing material returns a **card** decision with explicit reason codes; no new prose assignment is frozen. The existing Research/Threat Intelligence card remains available, without editing Research. No card is passed off as an article. Borderline source lineage stays human-reviewed.

An existing reviewed source/support plan is still required: this release automates the admission decision over that reviewed evidence; it does not infer that a second website is independent reporting. Context is optional for the new profile. If present, the approved immutable context package is checked; if absent, it does not become an invented source.

## Verification and release review

Normative data and examples are under schemas/content-agent-c2/v2.4. `story_reference.py` is an offline oracle, never a deployed model/worker. PHP implements the same predicates independently. CI generates role × claim, section × prose-kind, scenario consequence, warning and schema absence/null matrices, plus full document/result cases and the existing queue/preview/cover regressions. Runtime JSON/schema bundles must match byte-for-byte; manifests pin hashes. No tests make network requests or use live queue data.

The owner's drupal-v2.md/xen-v2.md files were not present in the accessible workspace or worker repository when this release was prepared. Editorial resemblance to those two approved examples is **UNVERIFIED** until the files become available; no substitute is presented as the owner's exemplar.

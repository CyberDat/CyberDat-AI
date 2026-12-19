# Story release c2-story-20261215.6

[Release .6](CONTRACT-RELEASE-20261215.6.md) governs ordinary entity locations and claim evidence.

[Release .5](CONTRACT-RELEASE-20261214.5.md) supersedes .4 on scenario calls, retries, consequence wording and cited guide names.

[Release .4](CONTRACT-RELEASE-20261214.4.md) takes precedence for identifier bindings, context checks, scenarios and hooks.

Normative additive profile: protocol **2.4**, document **5**, fact policy **c2-facts/12**, unchanged caps **c2-caps/2** and immutable context package **c2-context/2@2026-12-12.1**. Existing 2.1/2.2/2.3 inputs, versions, renderers, approvals and publication holds are not rewritten. This release authorizes neither installation, queue changes, model execution nor publication.

## Document and editorial boundary

The model submits `hook`, `what_it_is`, `what_happened`, `how_attack_works`, `what_this_means`, `what_to_do`, `unknowns`, `sources`, `attributions`, `fact_bindings`, `cover`. The body order is fixed by `story-policy.json`. Arrays contain `{kind, text}` paragraphs. what_it_is is explainer; what_happened/what_to_do/unknowns are fact paragraphs; how_attack_works may contain both. Hook is factual and cited. Scenario is a distinct structured object. Cover remains inert text and is never an evidence source.

450–900 Unicode words, including hook and scenario, excluding cover, citation numbers and generated fact-table cells. Word boundaries are the regular expression in the reference implementation; hyphenated/apostrophe words count together. No padding is allowed to manufacture sufficient evidence. The synthetic example uses repeated explanatory paragraphs only to exercise boundaries; it is not an editorial quality example.

Explainers contain no source markers, attributions, numeric/date/version/CVE atoms, or company/group/product names other than the exact target product. Ordinary lower-case language follows facts7; the inherited Unicode atom scanner still rejects other protected facts and unknown names. A product name containing digits cannot be written literally in an explainer: use a plain explanation without that label. An explanation is not proof of an event.

## Frozen facts and placeholders

Only server-derived `evidence_snapshot.story_support` authorizes facts. Its derivation is verified before freeze and again before result acceptance. The model cannot submit a replacement facts object. Exact typed rows retain separate component/vulnerable/fixed cells from reviewed vendor excerpts; all cells must be literal in the selected vendor fragments. Model prose never supplies these values.

Allowed placeholders: `{{affected_table}}`, `{{kev_date}}`, `{{cve}}`, `{{cvss}}`, `{{cwe}}`, `{{fixed_versions}}`. They are permitted only in fact paragraphs. The source role and fragment origins must also be attributed on that paragraph. Array blocks require every selected row/value origin, not merely one matching source. Scalar origins must agree on their canonical value; conflicting official dates/scores leave that slot unavailable. CWE values are compiled only from KEV/NVD ledger locations. A missing/null value is not replaced with the current date or an invented value. The renderer inserts escaped scalar values or a generated Vulnerable → Fixed table. A table block cannot appear in the hook. The expanded plain hook must remain 1–110 code points; WordPress titles/excerpts and cover prefills use that expanded text without citation syntax, never raw template braces. A model version-like token in any article/cover prose yields **VERSION_IN_PROSE**; other literal digits yield **NUMERIC_IN_PROSE**. Only citation markers are exempt from the digit ban. This prevents a model from placing the fixed release number in a vulnerable-version sentence; it does not certify that an upstream bulletin or a human-reviewed extraction plan is correct.

Fact binding offsets remain NFC Unicode code points in the original model paragraph. Placeholders and citation markers are masked with equal-length spaces before atom scanning. They cannot carry a fact binding. Every other protected atom needs exactly one valid ledger binding at an attributed source/fragment location. Never reconstruct offsets from rendered HTML.

## Scenario: consequences rather than invented incidents

`attack-consequences.json` is the closed, versioned map of attack types and allowed consequences. The frozen scoped evidence determines allowed attack types. Unknown types fail closed. No chain of consequences is inferred: authentication bypass does not automatically authorize remote code execution, card theft or a lateral movement claim.

The model writes the scenario in its own words and declares its attack type and consequence IDs. The VPS checks 80–150 words, no literal figures/versions/dates/CVE or active content, and can/could modality. Every declared consequence must be present in the text, authorized for the frozen attack type, and matched by the versioned effect patterns in scenario-policy.json. After those spans are consumed, remaining action roots or unrecognized modal consequences fail SCENARIO_CONSEQUENCE_DENIED. Neutral modal clauses have a separate versioned allowlist. This accepts paragraphs and paraphrases rather than requiring exact composer output; unrecognized wording must repair or fall back. It remains a deterministic conservative language filter, not universal semantic understanding.

“Attackers are already doing this” and equivalent observed-exploitation phrases require a non-truncated scoped CISA KEV entry or an explicit active-exploitation passage in received vendor/CERT text. Without that proof they fail SCENARIO_TEXT_UNSUPPORTED. General facts and foreign names cannot be added through the scenario.

Provenance requires `scenario: {path: model|template_fallback, repair_failures: [...]}`. A failure contains only the rejection code and SHA256 of the rejected text; rejected text is not stored. The normal path is model. The exact contract composer is accepted only as template_fallback after **two** declared failed scenario repairs and two honestly logged repair calls. The VPS checks the final template independently. A worker assertion about having attempted repair is telemetry, not cryptographic proof that a model ran. No model is invoked on the VPS.

## What [n] means

Each marker must resolve to the same frozen source and selected fragment IDs as its attribution. Roles come only from the contract attribution table; severity is an added NVD-only claim. The worker's statement that a citation is supported is not trusted.

For every factual paragraph and attribution: remove citation/placeholder syntax, NFC/casefold, tokenize Unicode words, remove only versioned stop words. At least half the distinct content words must appear in the selected fragments. Each factual sentence must likewise have at least half its content words in a source sentence of matching negative polarity (`not`, `never`, `no`). Claim-specific anchor stems must be present. All protected atoms must bind to those fragments. `critical` requires a severity attribution to NVD and an explicit NVD CVSS >=9.0. Vendor scores cannot satisfy that exception. A source containing a matching product name alone is insufficient to support a different assertion.

This is a deterministic conservative **support filter**, not a claim of complete semantic entailment or truth verification. Synonyms/complex negation can cause false rejections; logical implications and contradictory sources still require editorial review. quality.truth_verified remains false. Worker/VPS must reject rather than guess when this filter cannot establish the specified support. Split materially different claims into separate paragraphs.

## Warnings and common terms

Optional `result.warnings`: <=20 objects `{field, word, rule:"UNKNOWN_NAME", level:"warn"|"known"}`; word <=80 code points. Field must be a real prose field and contain the exact whole word. Digits, handles, whitespace, HTML, and names in the frozen entity ledger cannot use this exception. Facts, versions and missing evidence never become soft warnings.

UNKNOWN_NAME is a soft warning when the exact whole word is listed for that field, contains no figures/handles/HTML, and is not recognized as a protected entity. A previous common-term approval is **not required** for level warn. Recognition uses frozen ledger aliases, the release entity-name list, company/group/product markers and company-name suffixes from scenario-policy.json. Such entities remain blocking and cannot be masked by a warning. This recognition is explicit and versioned, not a claim that every possible unknown company can be identified.

New unrecognized terms are level warn and render yellow. Release/owner-confirmed common terms are stored/displayed level known without yellow. A worker cannot label an unapproved word known; an approved word submitted as warn is normalized to known by the VPS. Owner-only Confirm term verifies the saved version/hash/field/word and journals the private dictionary update; the editor then sees it as known. Existing frozen inputs/accepted documents and audit are not rewritten. Future inputs include the updated dictionary.

## Repair provenance

Up to **2** calls after the successful final plan/draft/[scenario]/verify group may have `stage=repair`, `role=repair`. All calls, including base/fallback calls, contain `role` equal to stage. Repair uses the declared accepted model/digest/parameters; it must not conceal retries, exceed token/context limits, or omit durations/tokens. A failed repair may precede the final successful repair and remains in telemetry; an accepted repaired result requires the last repair to be successful. No interleaving or extra verify calls disguised as repair is allowed. Maximum call count is 8; generation/lease budgets and fallback rules remain bounded. The server independently verifies the repaired document. It never invokes a model itself.

## Admission and preservation

Article admission requires >=2 reviewed original reporting groups, not URLs or feeds pointing to the same report. Inherited reviewed lineage, content_truncated=false, no derived report IDs and distinct publisher groups are required. Scoped support must exist for what_happened, attack mechanism and documented action; attack types use the approved CWE/impact fallback, with unclassified carrying no invented consequences. Mechanism roles are vendor_advisory, cert_advisory and researcher; fixes remain vendor-only. Missing material returns a **card** decision with explicit reason codes; no new prose assignment is frozen. The existing Research/Threat Intelligence card remains available, without editing Research. No card is passed off as an article. Borderline source lineage stays human-reviewed.

An existing reviewed source/support plan is still required: this release automates the admission decision over that reviewed evidence; it does not infer that a second website is independent reporting. Context is optional for the new profile. If present, the approved immutable context package is checked; if absent, it does not become an invented source.

## Verification and release review

[Release .4](CONTRACT-RELEASE-20261214.4.md) takes precedence for identifier bindings, context checks, scenarios and hooks.

Normative data and examples are under schemas/content-agent-c2/v2.4. `story_reference.py` is an offline oracle, never a deployed model/worker. PHP implements the same predicates independently. CI generates role × claim, section × prose-kind, scenario consequence, warning and schema absence/null matrices, plus full document/result cases and the existing queue/preview/cover regressions. Runtime JSON/schema bundles must match byte-for-byte; manifests pin hashes. No tests make network requests or use live queue data.

The owner's drupal-v2.md/xen-v2.md files were not present in the accessible workspace or worker repository when this release was prepared. Editorial resemblance to those two approved examples is **UNVERIFIED** until the files become available; no substitute is presented as the owner's exemplar.

[Release .4](CONTRACT-RELEASE-20261214.4.md) takes precedence for identifier bindings, context checks, scenarios and hooks.

Normative owner amendments: DERIVATION-v3.md and derivation-policy.json. Saved omissions prove unknowns without source negation; literal fixed releases get a dedicated required what_to_do placeholder when available.


## Separate cover line (.8)

Updated workers MUST emit factual `document.cover_line` for new stories, with source markers, attributions and fact bindings at `/cover_line`. The target product is optional in this field. The normative constraints, legacy fallback and refusal codes are in [CONTRACT-RELEASE-20261218.8.md](CONTRACT-RELEASE-20261218.8.md). It is not an illustration prompt and does not count towards article length.

Automatic server assessment exception: see [AUTO-IMPORT.md](AUTO-IMPORT.md), c2-auto-import/1. This does not alter historical human-reviewed plans.

# C2 article v3 — owner decision, 7 December 2026

Normative **contract only**. Review baseline: contract49eb74d. The owner's Xen Orchestra layout is the editorial reference: a consequence-led hook, lead, “In 30 seconds”, grounded attack sequence, version table, checks, action checklist, unknowns, fact card and product context. This commit performs no VPS/worker implementation, generation, queue operation, deployment or staging access.

## Versions and precedence

New wire protocol **2.2**, worker brief/evidence/result/request schema suffix **/2.2**, document schema **cyberdat-content-document/3**, facts **c2-facts/6**, caps **c2-caps/2** (unchanged), context **c2-context/1**, style **c2-style/1**, frozen support **c2-article-support/1**. Normative schemas/examples are in `schemas/content-agent-c2/v2.2/`. Previous root2.1 schemas, contexts-independent290 lexical vectors and all old cycles remain immutable historical contracts; do not silently reinterpret old jobs.

This document supersedes NEWS-FORMATS-v2.1 only for protocol2.2 news. FACT-CHECK-v6 supersedes field enumeration/citation/context authorization, while carrying forward the unchanged lexical scanner in FACT-CHECK.md. CONTEXT-v1 and PROTOCOL-v2.2 complete this revision. Existing evidence topic selection, approved HTTPS domains, robots, PID, native source extraction, source size/time/fragment limits, target associations and human approval remain required. No c2-source-text/1 value is introduced into the wire extractor_revision: existing `c2-vendor-text/1` remains required; source-adapter metadata is private.

## Document fields and rendering order

All lengths count Unicode code points, not bytes, UTF-16 units or graphemes. Prose leaves are plain single-paragraph strings: no HTML, Markdown links, CR/LF, invisible/bidi controls or executable content. Arrays carry paragraph/list boundaries. Structural arrays/IDs/status enums are not prose and do not supply quantities. Every displayed prose/scalar fact field is covered by facts6 and attribution; technical support IDs are never rendered as article text.

| Field | Shape and requirement |
|---|---|
| schema / format | Constant document/3; format news_explained or news_brief, equal to frozen brief.allowed_format. |
| headline_hook |1–110 code points. Identify threatened product/asset and a supported consequence. Never the empty headline pattern “vulnerability in X”. |
| dek |1–700 code points,1–2 sentences explaining present relevance. No unsupported “now”, incident or affected-population claim. |
| tldr |Exactly3 nonempty points, each≤450. Render fixed heading **In 30 seconds**; that heading is UI text, not an article statistic or measured reading-time promise. |
| key_facts |Required object: cve, status, product, impact, fixed_in, cwe. See exact rules below. |
| what_happened |Explained:2–3 paragraphs, each≤1600. Brief: exactly1. First sentence explains exploitation/consequence, not “this article discusses…”. |
| attack_steps |Explained only:3–5 `{support_id,title,text}` steps, title≤100/text≤700. Each title and body resolves to an approved target NVD/vendor mechanism passage. Documented mechanism, not a fictional incident or an instruction to attack. Replaces in_practice and Illustration completely. |
| affected_table |Explained only:1–10 `{support_id,component,vulnerable,fixed}` rows. All three cells must equal the corresponding frozen vendor row literally. Component≤300, range/fix≤500. No invented grouping, range arithmetic, inferred channel, or context-derived version. |
| how_to_check |Explained1–8 / brief1–3 `{support_id,text}` checks,≤600 each. Procedures/paths/UI/commands must be supported by approved product context or received bulletin, never guessed. Commands are inert text, never executed. |
| what_to_do |Explained1–8 / brief0–3 checklist items `{kind,support_id,text}`,≤600. kind=action requires a received vendor fix/workaround support item. For Azure absence case only the exact cloud template below. Render unchecked boxes; the model cannot claim the owner performed an action. |
| unknowns |1–5 strings≤600, each starts **The sources do not say ** and forms one sentence. Describes absence in the frozen sources, not absence of events in the world. |
| about_product |Required1–1600, from matching owner-approved context. Preserve meaning, including qualifiers. No new CVE scope, impact or exploit claim. |
| sources |1–20 unique selected sources, dense numbers1…N in array order, source_id and selected fragment_ids. Text/URLs/labels come from frozen source metadata, not model inventions. |
| cover |Required `{hook,scene_lines,template_hint}`. hook≤40;1–5 scene_lines, each≤40, no embedded newline. Every line has source support and fact bindings. template_hint is exploited/cvss/versions/web/cloud/logs and must be allowed in the frozen job. Text-only cover specification; no image generation, URLs or uploads are authorized. |
| fact_bindings / attributions |Required technical metadata described below. They are not prose, paragraphs or extra evidence. |

Brief keeps headline/dek/TLDR/fact card/about/cover with the same checks, one short what_happened paragraph, checks/actions/unknowns. **attack_steps and affected_table are absent**, not empty fictional placeholders. No old title/summary/sections/in_practice/illustration_prompt/html/image_url extras are accepted. Renderer maps headline_hook→WordPress draft title and dek→lead; source text/model strings are escaped, never evaluated. No publish/schedule operation is introduced.

### Exact fact-card values

- cve equals the sole frozen target CVE.
- status is known_exploited if an active confirmed target KEV source exists (its frozen role is cisa_kev); otherwise reported when a selected official NVD/vendor/MSRC record exists, otherwise unknown. A known_exploited label requires exploitation attribution to KEV. “Reported” is not “safe”.
- product equals the registry's reviewed display_name for this job's context key. The frozen target must match a reviewed target alias and still be supported by primary evidence; context cannot resolve a conflicting CVE identity.
- impact is supported NVD/vendor prose or null when not supported; no context-only CVE impact.
- fixed_in is the ordered, deduplicated list of literal fixed cells in frozen vendor rows, or null if none. No context/RSS/link-only version, invented version, range split or guessed “latest”.
- cwe is the ordered unique list of target CWE facts with selected NVD/vendor locations, or[] when absent. Null/empty UI labels mean **not supplied by the frozen sources**, not “no fix/CWE exists”.

CVE/CWE/version cells contain raw values, not embedded [n]. Renderer adds the validated attribution marker beside each cell. The same applies to product/status and cover labels. Numeric/enum values never become free evidence by being in a card.

## Citation and source-role contract

Prose cites dense source numbers using **[n]**; sources are ordered1…N, not arbitrary IDs or “according to” on every line. Every literal marker must have a matching attribution for that exact leaf field and source. No [0], [01], unknown/nested brackets, raw model URLs or generated Markdown links. Markers are masked with equal-length ASCII spaces before lexical scanning so their digits are not quantities and original code-point offsets do not move. Bindings may not cover citation spans.

`attributions[] = {field,claim,source_id,fragment_ids,marker,support_id}`. field is an existing displayed leaf JSON Pointer; enum status is also allowed. marker must map to this source in document.sources; fragments must belong to both the frozen source and declared document reference. support_id is the frozen support/omission ID when needed, otherwise null. Atomic/card/cover values use the same metadata; renderer displays [n] adjacent to their field/caption. Cover text itself contains no [n] so its40-character graphic limit remains literal; citations appear next to its caption.

| Claim | Allowed factual role |
|---|---|
| exploitation |cisa_kev, active/confirmed target only |
| affected_versions / fix / workaround |received target vendor_advisory; explicit matching passage |
| vulnerability_description / impact / attack_mechanism |target NVD or received vendor_advisory |
| cve_identity |selected target official record; never context/link-only |
| cwe_identity |target NVD or received vendor_advisory |
| product_context |owner-approved context under CONTEXT-v1, or selected NVD/vendor general product passage |
| how_to_check |approved context procedure in allowed field, or received vendor procedure |
| source_limit |selected official/vendor frozen-source-set omission; a model cannot turn omission into a world claim |

The original v2.1 roles are preserved, not weakened by markers. An inline [n] alone is not proof: both sides validate source membership, role, target and supporting fragment. A fragment mentioning exploitation in vendor/NVD prose does not substitute for KEV. A context occurrence of a number/name does not authorize a CVE claim. Fact bindings now select **location_index** in the frozen fact; attributions and that location must agree on cited source/fragment. Merging one canonical fact across context and vendor sources must not erase authority restrictions.

## c2-style/1 — deterministic checks plus editorial review

Mechanical failures are422 with bounded code/field/offset; rejected text is not stored. ASCII-case-insensitive matching uses NFC and collapsed ASCII whitespace privately; no prose is silently rewritten. One sentence ends at . ! ? followed by whitespace and an uppercase letter, or end of leaf; periods inside a version/decimal are not sentence boundaries. Citation markers are removed from the private sentence comparison.

1. STYLE_HEADLINE: reject `vulnerability/vulnerabilities in/of/affecting` as headline template. Consequence/subject must have the proper primary/context support; owner editorial review decides whether the hook actually explains both rather than sensationalizing it.
2. STYLE_NOW: first what_happened sentence needs exploitation or consequence signal plus an impact/exploitation attribution. Signal: exploit(ed/ation), or can/could/may/allow(s)/let(s) followed by access/control/take over/expose/bypass/execute/disrupt/steal/alter/leak/compromise/put/give. This is a bounded style check, not an entailment model. No evidence of exploitation means choose a supported consequence, not invent exploitation.
3. STYLE_DEK:1–2 sentences. STYLE_REPEATED_ATTRIBUTION: at most one “according to” in all displayed text; markers remain required. Zero is preferred.
4. STYLE_SUPPLIER: standalone supplier/suppliers forbidden; use vendor, vendor's, from vendors, or the evidenced company name. Existing name-marker rules are unchanged: generic “vendor instructions” can still be UNKNOWN_NAME; prefer “the vendor's instructions” or “instructions from vendors”. This does not add a capitalization exception.
5. STYLE_HYPOTHETICAL: standalone imagine/imagined/imagining and Illustration: forbidden. Attack steps must point to the documented mechanism. Never pad3steps by inventing a scenario; downgrade to brief if three supported steps do not exist.
6. STYLE_EMPTY_PHRASE: the complete versioned blacklist is the `BANNED` list in the review oracle, enumerated here: “A reader can compare”; “to determine if they are at risk”; “to determine whether they are at risk”; “to find out whether you are at risk”; “check the supplier”; “consult the supplier”; “refer to the supplier”; “users should remain vigilant”; “it is important to stay informed”; “this highlights the importance of”; “follow best practices”; “check the vendor website”; “check the vendor's website”. Case/ASCII-whitespace variants match. Concrete supported checks such as the approved About page or server command replace filler. This blacklist is deliberately finite; editorial review also rejects empty paraphrases not mechanically listed.
7. STYLE_UNKNOWN_WORLD_ASSERTION: unknowns are single sentences with the required prefix; no second sentence asserting “no attacks/data loss occurred”. Omission claims are bounded to the actual frozen source set and supported by its reviewed omissions record. They are not proof of no incident.

### Azure action absence

For context_key=azure-api-management, action policy comes from selected official Microsoft/vendor material. If explicit customer action exists, only supported actions may be listed. If it is absent from the frozen vendor source set (including a stored MSRC RSS fallback), what_to_do is exactly one item:

`{kind:"cloud_action_unknown",support_id:null,text:"Microsoft has not said whether customers need to act"}`

No guessed update/restart/rotate/check-tenant advice. This owner-approved wording refers **only to the frozen sources**; unknowns must state that scope and render source-limit markers adjacent to it. It is not a claim that Microsoft has never issued guidance elsewhere. The exact Microsoft name still needs an evidence binding; only this complete verified template permits that name's approved context location in what_to_do. No other context atom/procedure gains that exception. A different product, changed wording, additional action or state other than not_stated_in_frozen_vendor_sources fails CLOUD_ACTION_UNSUPPORTED.

## Frozen article support and honest format gate

VPS/operator builds and freezes article_support **before claim** from selected evidence and approved context; it is input data, never a worker-provided permission. It contains context_key, allowed_formats, paragraph_support,3–5 target attack-step support units when available, literal vendor affected_rows, check/action support units, cloud_action_state, allowed_cover_hints and reviewed source omissions. All IDs, source roles, fragments and literal values are independently validated against the immutable snapshot. This is an extension of existing pre-freeze human-reviewed scope, not a model semantic oracle or Research rewrite.

Explain only if evidence supports2substantive paragraphs,≥3documented steps,≥1complete vendor affected/fixed row, a supported check and an explicit vendor action. Otherwise allow a sufficient brief or block; do not stretch a narrow card into a long wrapper. Context is mandatory for these reviewed products; a missing/mismatched context record blocks with CONTEXT_REQUIRED/CONTEXT_PRODUCT_MISMATCH. Unsupported table rows/actions/steps are rejected even if their words/versions already occur somewhere else in the ledger.

Cover hint permissions are source-bound: exploited→active target KEV; cvss→target-keyed numeric NVD/vendor CVSS; versions→received vendor rows; web/cloud→approved product description; logs→actual approved check/log passage. A hint only selects a visual template; it never asserts a score/version/event. All rendered cover hook/scene text is checked independently. No arbitrary scene can be justified just by choosing “cloud”.

Human review must still verify semantic entailment, qualifiers, scope, readability and hook accuracy. Lexical membership, source roles, finite style rules and model self-checks do not certify every paraphrase, name or relationship. Publishing still requires the owner; no worker authority changes.

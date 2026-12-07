# C2 v2.1 — news_brief and news_explained

Normative reviewed specification, not a claim of completed editorial acceptance. `article_type` remains news; `brief.allowed_format` and `document.format` select the representation and MUST match. The subject/target cannot expand frozen factual authority. News output remains a human-reviewed draft, never an automatically published WordPress article.

## Gate and wire representation

**news_brief** keeps title, summary and the existing four ordered sections: confirmed_facts, technical_analysis, recommendations, uncertainties, followed by sources. Only narrow supported statements are permitted. A public source link without retrieved text is not an inspected bulletin. Missing vendor text is an explicit limitation, not permission to invent affected versions, fixes or workarounds.

**news_explained** requires received, target-verified and complete/nontruncated vendor bulletin text, cleared by the pinned detector, selected into evidence and usable for affected scope and remediation. Sufficient here means those specific claims are present, not merely a long page or a vendor URL. Gate also verifies the target-scoped descriptive/official evidence. A bulletin lacking an affected-version range or fix may state that limitation; the model cannot fill it. If the supplied material cannot support an explanation, gate returns news_brief or blocks, never an empty “explained” wrapper. CISA KEV is separately required to assert known exploitation, not as a prerequisite to explain every vulnerability.

Preserve the existing document title. `summary` is the **lead** in plain language; it is not duplicated as a section. Ordered `sections` are exactly what_happened, in_practice, who_is_affected, what_to_do, uncertainties. `sources` is the existing structured source/fragment-reference array, rendered after the sections. This represents all seven owner-requested parts without duplicating text or introducing arbitrary result keys. Fact pointers are `/title`, `/summary`, `/sections/0/body` through `/sections/4/body`; title, lead and **every** section are checked. illustration_prompt remains disabled/null; in_practice is prose, not an image-generation authorization.

| Part | Required behavior |
|---|---|
| lead (`summary`) | Explain what the evidence establishes in ordinary words; no unsupported severity, statistics or impact. |
| what_happened | Describe the target event/vulnerability and distinguish announcement, source claim and confirmed scope. |
| in_practice | Start with the exact label `Illustration: `. A hypothetical everyday scenario, never presented as an observed incident. No invented organization, product, quantity, date, version, mechanism, exploit step or affected population. All protected atoms still need evidence/bindings. |
| who_is_affected | Give affected versions only as stated in the received vendor bulletin. Explain how to compare an installation's product/version with that scope. Commands, paths or specific UI actions require explicit support; no fabricated verification procedure. State missing range details honestly. |
| what_to_do | Attribute the fix to the vendor bulletin. Mention a workaround only if explicitly supplied by that bulletin. Generic suggestions may use ordinary words, but cannot smuggle a new technical claim, version, number, command or promised outcome. |
| uncertainties | Name missing/conflicting evidence and scope limits. Negated and hypothetical statements are checked by the same fact policy. |
| sources | Cite only frozen sources/fragments actually supplied. Show link-only URLs separately and explicitly as unread references. |

The five-section form is necessary, not sufficient, for a readable explanation. Pilot editorial review assesses clarity, useful scenario, accurate scope/remediation, attribution and uncertainties independently of schema/fact-membership PASS. A card with headings is not automatically an accepted article.

## Mandatory attribution instructions

The server-built prompt MUST require, and the worker MUST preserve:

1. “Exploited in attacks”, “known exploited” and equivalent assertions may cite **only the target's active CISA KEV record**. A general CISA announcement, NVD entry or vendor page does not substitute. Without KEV support, omit that assertion; do not turn lack of evidence into an assertion of no exploitation.
2. Affected versions and fixes cite the **received target vendor bulletin**. A workaround cites an explicit vendor-bulletin passage; absence of a workaround passage means no workaround claim.
3. Vulnerability description cites selected NVD or received vendor evidence. Do not promote a secondary summary into primary attribution.
4. `document.attributions[]` records field pointer, claim category, source_id and fragment_ids. Multiple claim categories in a field need separate entries. Supported categories are exploitation, affected_versions, fix, workaround, vulnerability_description. Each entry must resolve to document.sources and the matching role (cisa_kev; vendor_advisory; nvd/vendor_advisory respectively). No link-only URL or arbitrary source ID can satisfy it. Fact bindings remain independent, full-span and mandatory for protected atoms.
5. A renderer displays the corresponding validated source link beside the relevant paragraph/section; model prose contains no raw HTML or Markdown links. Plain common measures and the illustrative label do not create facts or permit a fabricated citation.

VPS independently verifies source/fragment membership, role, target relation and available supporting passage; worker PASS flags do not replace checks. Free-form semantic entailment is not certified by c2-facts/5. Final human review must compare each assertion and qualifier with the cited passage, including dates, exploitation and remediation. Neither a model self-check nor a typed attributions entry proves the passage entails the sentence. Do not claim a lexical validator automatically detects every paraphrase of exploitation or every false relationship.

## Stability and rollout boundary

No algorithms of the existing Tools change. No Research, Content runtime, staging configuration, WordPress post/category or queue changes are part of this document commit. Later implementation needs identical PC/VPS schemas, all old/new vectors, scoped evidence and detector integration tests, then separate deployment and batch-2 authorization. Batch-1 snapshots and decisions remain untouched.

## Frozen-guidance wording

The following static English guidance avoids unsupported marker uses such as “vendor statements”. Insert only these instructions plus the validated target/format; no source text can add instructions. Every line was checked by the c2-facts/5 reference. These instructions state the attribution policy; they do not supply facts or override role-specific validation.

- Explain the supplied issue in plain language.
- Use only the supplied evidence; do not browse or execute anything.
- Attribute known exploitation only to the supplied CISA KEV record.
- Attribute affected versions, fixes and any workaround only to retrieved bulletins from vendors.
- Attribute the vulnerability description only to supplied NVD records or retrieved bulletins from vendors.
- Label the hypothetical scenario as an illustration and add no new facts.

# c2-story-20261214.3 — evidence-derived admission and facts

Additive uninstalled profile2.4/document5, fact policy c2-facts/10. Prior live2.2/2.3 snapshots, source ingestion, queue and editorial decisions are not rewritten. Owner decisions14.12 are normative; derivation-policy.json and attribution-roles.json carry the tables, not manual PHP copies.

## Mechanism and admission

A complete scoped vendor_advisory, cert_advisory or researcher passage may explain a mechanism. Researcher is not mandatory. A topic title or a bare CWE is not a mechanism: the positive passage must describe the installer/request/check/input/etc. that makes the weakness work. Exclusions apply to each sentence, so a sentence saying secured sites are not vulnerable does not erase the next sentence describing the exposed installer. Compiled mechanism_origins identify the actual passages. Result attributions for how_attack_works are checked against those passages/roles as well.

NO_ATTACK_MECHANISM means that no eligible received source describes the mechanism; empty legacy attack-step annotations or an empty attack-type classification alone cannot manufacture that refusal. Actual mechanism text also supplies what_happened material. Existing trusted action units, an explicit vendor directive, or literal vendor fixed rows supply what_to_do material. A card decision remains correct if there is not enough complete independent evidence or actual action/mechanism material.

In particular, KEV + original vendor advisory (two reviewed independent reporting groups) + described mechanism + documented correction is article; no researcher blog is required. Truncated sources, syndication and NVD references do not become independent original reports. This does not claim that KEV alone is enough. Upstream owner topic selection remains in force.

## Attack type fallback

Use explicit scoped impact classification first. If empty, apply the versioned CWE/impact table:287/306→auth_bypass;863/862/285→privilege_escalation (authorization-bypass family);94/78/77→rce;200→data_exposure;400→dos;79→client_script_execution. CWE754 plus site-takeover impact→site_takeover. Impact patterns may supply the same classifications.

If CWE/impact exists but has no approved mapping, use unclassified, not an empty array. No specific consequence is invented for it; the consequence list is empty and its scenario must remain neutral. An empty classification is reserved for absent CWE and impact. Classification does not prove a mechanism or independently grant article admission.

## CVSS and data normalization

A CVSS vector label3.1 is never a severity score. Valid complete CVSS3.0/3.1 Base vectors are scored by the [FIRST v3.1 Base equations and Appendix A rounding](https://www.first.org/cvss/v3.1/specification-document). Only the Base score is derived; optional metrics are validated but do not change that Base value. Malformed/duplicate/missing metrics fail closed. Explicit NVD score values are also accepted; conflicting scores remain unavailable. Unsupported vector versions do not turn into numeric scores. No new dependency is introduced. All2592 Base-metric combinations are cross-checked independently in Python/PHP, in addition to fixed golden examples.

Drupal vendor + generic Core is displayed as Drupal core in the brief topic and story_support; the raw reviewed scope and Research data stay intact. Other vendors do not inherit that alias. Heading labels such as About/Overview/Introduction are excluded from entity_names and from the protected-name scan when the entire alias set is only such labels. Real names such as About Labs remain protected. Other name/fact rules are unchanged.

## Unknowns are saved evidence omissions

story_support.omissions is compiled from empty scoped fields (affected_count, actor, attack_vector, fixed_versions, cvss), preserves recognized reviewed omission IDs, and supplies deterministic IDs for the remaining empty fields. Each record has fact_key, topic, reviewed source IDs and SHA256 of those complete non-context sources. Labelled positive values and a valid vector's attack vector prevent false omissions; conflicting CVSS is not described as an absent score.

An unknowns attribution references that saved record. The field must still be empty, the paragraph must discuss its topic, and its source must be in the reviewed set. No source is required to contain a sentence saying that the field is missing. This special proof replaces negative-keyword/lexical overlap checking only for source_limit in /unknowns; atom bindings, numbering, scope and other claims remain enforced. The server recomputes the package on freeze/acceptance; the worker cannot submit its own missing-fact claims.

## Fixed releases in what_to_do

fixed_versions is a deduplicated list extracted only from reviewed vendor affected_rows.fixed cells, with one literal vendor-fragment origin per release. It is not taken from the product/component column or inferred from a range. New {{fixed_versions}} uses claim fix, vendor-only, with all selected origins bound; renderer outputs a comma-separated escaped list. For Drupal the exact output is11.4.14, 11.3.23, 10.6.23.

When fixed versions are available, what_to_do must contain {{fixed_versions}} or {{affected_table}}. Omitting both fails FIX_VERSIONS_MISSING. Literal model version numbers still fail VERSION_IN_PROSE. Thus “update to Drupal” cannot silently pass without known corrections. Worker must adopt the new placeholder and proof origins; VPS never invents or silently rewrites prose.

## Fixtures and installation boundary

Historical public worker fixtures are explicitly named historical-* and are regressions only. The owner requested fresh staging snapshots14–17, latest revisions, exported SELECT-only without leases/credentials. Those current fixtures must replace stale pilot inputs in the final pilot check; do not call historical results current. Exchange may honestly remain card if its current vendor/CERT mechanism or complete independent material is absent. Never clear truncation or relabel a source to force4/4.

No installation, live generation, synchronization, queue operation, decision or publication is authorized by this branch. Current snapshots are copied through a separate read-only exporter; its output receipt and SHA256s are local evidence. Worker changes are a separate task: policy10, new derivation tables, scoped omissions, canonical product and fixed_versions placeholder/proofs.

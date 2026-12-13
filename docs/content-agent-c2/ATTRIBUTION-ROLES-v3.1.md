# Attribution roles — c2-v3.1@2026-12-12.3

Release.4 supersedes this historical description where noted in GUARDRAILS-v3.1.md: c2-attribution-roles/2 includes the field-sensitive cyberdat_context matrix as well.

The unchanged verdicts of the7d68caa reference are normative. `schemas/content-agent-c2/v2.3/attribution-roles.json` is the single external-source matrix, revision c2-attribution-roles/1. It is initialized from the exact previous reference function, not an edited VPS table. Both the reference and VPS read this file (VPS's bundled byte-identical copy is covered by its resource manifest). Unknown claim/role combinations are denied. Existing cyberdat_context field/fragment restrictions and the cloud-action exception remain separate and unchanged.

The contract contains exhaustive kind=role examples for all12 claims ×6 external roles, including the denied pairs. Previous context-role controls remain. VPS conformance tests MUST execute kind=role; filtering these cases out is a test failure. CI also verifies that the bundled matrix equals the contract file. There is no hand-maintained PHP role table.

For submit/complete422 responses, `error.field` identifies the document field being validated (e.g. /unknowns/0). An ATTRIBUTION_ROLE response additionally supplies the exact validated claim and source role as bounded enum identifiers. `offset` stays null for a role mismatch because it has no character span. Global result errors may identify /result/document. Never return rejected prose, prompts, evidence text, credentials or arbitrary exception messages in these diagnostics.

Example denied attribution: `{"code":"ATTRIBUTION_ROLE","field":"/key_facts/cve","claim":"cve_identity","role":"other_official"}`. Conversely source_limit/cert_advisory in /unknowns/0 is allowed by the role matrix; other support, citation and fact rules still apply. Allowing a source role does not waive provenance, source-limit supports, ledger bindings or human approval.

The release adds optional diagnostic identifiers to the error schema and exhaustive role examples. Protocol2.3, document4, c2-facts/7, context release, lexical policy, source domains, retrieval controls and illustration limits do not change. Worker integration is a separate owner task; it must consume the new contract release and shared matrix.

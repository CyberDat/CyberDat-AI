# c2-facts/3 validation — 29 November 2026

Parent contract: `5fd1701e694f3a1ef0840f33fe0854499cd13774`. Only docs/content-agent-c2 and schemas/content-agent-c2 change in this contract commit. No live changes, model generation, token/account creation or installation.

Executed: Draft 2020-12 with format assertions and a closed local registry: 12 schemas valid, 20 valid messages accepted, 45 invalid messages rejected, 8 cycle messages valid; three dependent JCS hashes correct. Reference: 201/201 vectors, original 114 decisions unchanged plus 87 newly authored cases with explicit codes; six cycle fields, five positive documents and all 65 caps entries/130 priority properties pass.

FACTS3-REVIEW.md contains the exact executed reference, every new vector/result, frozen SHA256 and hash transitions. CWE is additive kind cwe, with evidence and a full-span binding. Protocol remains 2.0 but policy c2-facts/3/c2-caps/2 is mandatory; old-policy peers fail closed. Other fact rules, human approval and transport protections remain.

Publication: GitHub API, ordinary update of feat/content-agent-c2-contract from the exact parent, no force; compare complete local/remote tree before updating the ref. Gitleaks default rules scan new files and commit range, no new allowlist. All examples are synthetic; model digests in examples remain nonfunctional fixtures.

After this contract passes, the separately authorized VPS code continues in feat/content-agent-c2-vps-3 from the published contract commit. The older VPS branch is preserved. Installed HTTP/Basic Auth, actual model use and pilot quality remain outside this task.

# c2-facts/2 validation — 28 November 2026

Parent contract:347a20cd508727b63fc2f01c82284c66ad25a82b. Owner authorized a contract correction and explicitly instructed stopping after its report. Only documentation/schema/fixture files under docs/content-agent-c2/ and schemas/content-agent-c2/ are changed. No VPS implementation, plugin, DB, live configuration, Nginx, credential, Research/72h observer, map, tool, production or main change.

## Executed checks

* jsonschema4.19.2, Draft202012Validator, FormatChecker enabled, local referencing.Registry only; no network schema retrieval.
*12/12 schemas valid;20/20 valid messages accepted;45/45 intentionally invalid messages rejected.
*8/8 cycle messages schema-valid; evidence/input/result hashes recomputed and checked; original article text, source strings, ledger aliases and binding offsets unchanged.
* All63 original fact/boundary vectors individually reviewed and computed by the report's reference harness.62 expectations unchanged; E03 changes REJECT→PASS according to the explicit single sentence-initial capital exception. Inputs were not altered or prefixed with invented markers.
*51 added vectors cover lowercase text, candidate names, CamelCase, capital chains, sentence boundaries, removed markers, known aliases/caps priority, all protected fact classes and original code-point offsets.
*114/114 vector outcomes match their independently computed expected decisions; six cycle article fields pass, with11 protected atoms bound.
* All47 c2-caps entries pass ordinary contexts and require evidence after vendor:94/94 property checks.
* Five schema-positive document-bearing fixtures each pass six actual text-field checks:30/30.
* Six semantic-invalid yet schema-valid fixtures independently yield their intended codes (bad hash, model digest, disabled illustration, new CVE/name/number); they are not mislabeled schema failures.
* Numbers/Date/Version/CVE normative blocks are byte-identical to the parent contract. The removed glossary is not replaced by another ordinary-word dictionary.

The complete before/after table for every original vector, all added vectors, cycle field results, hash transitions and the executed reference script are in FACTS2-REVIEW.md. The reference process asserts Unicode15.1.0 and maps normalized characters back to original code points, including combining/astral test cases. It is a review harness for these fixtures, not deployed code or proof of exhaustive natural-language parsing/semantic truth.

## Security/publication controls

Before publication scan both directories and the new Git commit range with gitleaks8.30.1 built-in default rules, --redact and --ignore-gitleaks-allow, without a new allowlist or baseline. Final executed scan and published SHA/tree are supplied in the delivery report. All examples are synthetic; no live credentials or private fixtures are included. Example model digests and zero lease token must never be provisioned.

Publish through GitHub API only to feat/content-agent-c2-contract, with parent347a20cd and expected current branch SHA, no force. Local and remote complete tree SHA must agree before the branch update; read back exact branch/commit/tree and file set afterwards. Existing source/runtime files remain byte-identical. Publication does not enable any route or generation.

**PASS applies to the contract/fixture verification only.** A real VPS/PC implementation, authentication provisioning, model inference and pilot acceptance have not been performed. Per owner clarification, stop after the contract report; do not start feat/content-agent-c2-vps in this task.

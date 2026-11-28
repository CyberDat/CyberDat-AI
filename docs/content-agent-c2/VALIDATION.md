# C2 documentation validation — 28 November 2026

Scope: new files only under docs/content-agent-c2/ and schemas/content-agent-c2/; base d0df9ca3698336ea0ee770c00821f04adeaf61af. No plugin/client implementation, active configuration, database, credentials or endpoint changes. No Research/Map/72h task interaction, deployment, main update or production access.

## Executed checks

Validator: **Python jsonschema4.19.2, Draft202012Validator, FormatChecker enabled**. Local referencing.Registry contains all12 schema IDs; no external schema retrieval. All12 meta-schemas checked. No test expectations were changed to force PASS.

```text
Schemas:                                  12 valid
Schema cases:                             65/65 expected outcomes
  positive examples accepted:             20/20
  deliberately invalid examples rejected: 45/45
Schema-valid / semantic-invalid shapes:    6/6 schema-valid as specified
Full-cycle request/response messages:      8/8 valid
Cycle request IDs / hashes / locations:    PASS
Cycle aggregate request/response budgets:  PASS
Semantic fact/boundary specification:      63 vectors, not executed as a fact engine
```

The6 semantic rejection instances are intentionally schema-valid: wrong input hash, unapproved model digest, future illustration text, new CVE/name/number. Their expected business rejection is normative future implementation acceptance, **not** a claim that JSON Schema detects them. There is no new fact-checker code in this branch, so63 fact/boundary vectors have not been advertised as63 runtime PASS.

Synthetic cycle SHA256 checks compare full sorted-key JSON bytes matching JCS for the fixture's simple ASCII/limited-number data. Future implementations must implement RFC8785, not assume Python sort_keys alone is a general JCS implementation. Exact ledger source offsets and output binding bounds checked. Source text/names/CVE/model digests/zero lease token are explicitly synthetic; no live credentials or private fixtures are included.

Security pre-scan: **gitleaks8.30.1**, built-in default rules through an explicit useDefault config, --redact, --ignore-gitleaks-allow, no added allowlists/baseline. Both new directories:0 findings. The final new commit range base..HEAD must also pass the Git-history scan before publication; its actual output and SHA/tree verification are reported in the delivery result. Existing already-public base history is unchanged, not republished as newly authored material.

## v1 compatibility review

WORK-SPLIT lists exact files/lines at base. No changed v1 files. Existing leases/transactions/human review and six Content tables are retained. v2 is separately negotiated and requires additive execution/receipt metadata, a typed derived brief, real-document validation and operator auth lifecycle. This is explicit future work, not a configuration switch or removal of current mock_only guards. Publishing schemas cannot enable v2.

## Operational inputs / limitations

Real model digests, worker identity/secret provisioning and separate worker Basic account require future operator input/permission. Examples are not deployable configuration. Current paper/threat/AI evidence limits remain. VPS editorial-history lifetime has not been set by the owner; preserve history and stop safely at capacity until separately approved. c2-facts/1 is deliberately conservative and cannot guarantee semantic truth or recognize every real-world use of a generic word as an entity. Owner review of that stated boundary is necessary before real generation; no promise of universal factual safety is made.

Read these results as **PASS for the document/schema checks**, not runtime C2 acceptance, model quality, pilot acceptance or production readiness. No24-card pilot, worker generation, API claim or server test requiring a write has been executed.

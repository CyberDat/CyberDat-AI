# c2-facts/6 / article v3 contract review

**PASS — offline contract acceptance.** No VPS plugin, worker, staging, database, queue, model or configuration was used/changed. This is not a real-generation/72h/runtime acceptance report.

## Measured validation

- 107 new schema vectors: 56 valid / 51 invalid, all matched.
- 106 new policy vectors: source roles, context restrictions, cover/card/support/citation/style/all-leaf facts and offsets, all matched.
- **213 new vectors total.**
- 79 old schema vectors unchanged and matched; **290/290 old lexical vectors** unchanged and matched the byte-preserved independent facts5 oracle.
- Both full eight-message2.2 cycles: **16/16** message-schema checks; evidence/input/result JCS hashes, complete-policy and byte bounds pass.
- 28 schema files checked as draft2020-12 (13 historical +15 new); local-only registry, format assertions, no HTTP retrieval.
- All40 reviewed context name/interface spans match their original field/code-point locations; file/canonical/annotation hashes match. All14 static guidance lines (7 per cycle) pass the old lexical oracle.
- Review runner: **451/451 checks**. One aggregate check invokes the290-vector oracle; do not pretend these totals count independent real articles.

Positive synthetic document bytes (JCS): explained 8494, brief 4660. These byte counts are not measured model tokens or timings; future worker must benchmark budget fit. All existing model/token/time/byte limits remain; no real generation was run.

## Old data preservation

No old vector decision, schema or cap record is edited. Facts6 changes new-field traversal, citation syntax and location/source authority, not the underlying facts5 name/number grammar. Original package hashes:

- `examples.fact-cases.json`: `a80c3c1d36650588281860f6fbd517a8d20c6931dcff428df535191f27b9b4ca`.
- `caps.json`: `5d00baeca3f6549f41ae7e289865256baf7e9a5e5266737f1c24da171b3bc619`.
- `examples.cycle.json`: `e2f4942ba3b9a5e564a9a541b8872ca4fc196cdcb31e919169357af61ee59b97`.
- `examples.explained-cycle.json`: `3131997aac9c9c3b09f93f209c0c609ba678f14fca1a9586ed11c68b6363215c`.

c2-context/1 includes3 owner-supplied records,40 source-bound reviewed name/label spans and registry aliases. No new global caps exception or ordinary-word dictionary. The reference oracle's synthetic context Git commit is fixture-only: production implementation must compare the approved installed package's release commit, not that fixture value or any worker-supplied40hex string.

## Semantic oracle scope

`tests/content-c2-contract-v3/policy_reference.py` is an offline review algorithm for the explicitly specified deterministic rules. JSON Schema alone is not claimed to check source roles, meanings, facts, bindings or editorial quality. Source-limit claims refer only to reviewed omissions in frozen sources. Hooks, paraphrase entailment and qualifiers still require mandatory human review. Valid local flags never replace independent server checks.

Each policy input is structurally checked first. Golden fixtures contain the complete v3 fields, metadata and bindings. Negative vectors isolate the named rule; rejected table/card/support/source roles are not disguised as malformed JSON. Original old2.1 examples are validated under old2.1 schemas, never rewritten to make a new schema pass.

## Expected versus independently executed result

| Vector | Expected | Actual | Machine code |
|---|---|---|---|
| explained-all-fields | PASS | PASS | — |
| brief-all-fields | PASS | PASS | — |
| empty-phrase-1 | REJECT | REJECT | STYLE_EMPTY_PHRASE |
| empty-phrase-2 | REJECT | REJECT | STYLE_EMPTY_PHRASE |
| empty-phrase-3 | REJECT | REJECT | STYLE_EMPTY_PHRASE |
| empty-phrase-4 | REJECT | REJECT | STYLE_EMPTY_PHRASE |
| empty-phrase-5 | REJECT | REJECT | STYLE_EMPTY_PHRASE |
| empty-phrase-6 | REJECT | REJECT | STYLE_EMPTY_PHRASE |
| empty-phrase-7 | REJECT | REJECT | STYLE_EMPTY_PHRASE |
| empty-phrase-8 | REJECT | REJECT | STYLE_EMPTY_PHRASE |
| empty-phrase-9 | REJECT | REJECT | STYLE_EMPTY_PHRASE |
| empty-phrase-10 | REJECT | REJECT | STYLE_EMPTY_PHRASE |
| empty-phrase-11 | REJECT | REJECT | STYLE_EMPTY_PHRASE |
| empty-phrase-12 | REJECT | REJECT | STYLE_EMPTY_PHRASE |
| empty-phrase-13 | REJECT | REJECT | STYLE_EMPTY_PHRASE |
| hypothetical-imagine | REJECT | REJECT | STYLE_HYPOTHETICAL |
| hypothetical-imagine-uppercase | REJECT | REJECT | STYLE_HYPOTHETICAL |
| hypothetical-imagined | REJECT | REJECT | STYLE_HYPOTHETICAL |
| hypothetical-imagining | REJECT | REJECT | STYLE_HYPOTHETICAL |
| hypothetical-illustration | REJECT | REJECT | STYLE_HYPOTHETICAL |
| supplier-word | REJECT | REJECT | STYLE_SUPPLIER |
| empty-headline | REJECT | REJECT | STYLE_HEADLINE |
| dek-three-sentences | REJECT | REJECT | STYLE_DEK |
| according-every-sentence | REJECT | REJECT | STYLE_REPEATED_ATTRIBUTION |
| unknown-world-claim | REJECT | REJECT | STYLE_UNKNOWN_WORLD_ASSERTION |
| first-phrase-not-timely | REJECT | REJECT | STYLE_NOW |
| citation-unknown | REJECT | REJECT | CITATION_UNKNOWN |
| citation-zero | REJECT | REJECT | CITATION_SYNTAX |
| citation-leading-zero | REJECT | REJECT | CITATION_SYNTAX |
| citation-nested | REJECT | REJECT | CITATION_SYNTAX |
| cover-inline-marker | REJECT | REJECT | COVER_CITATION_IN_TEXT |
| html-in-text | REJECT | REJECT | FIELD_TEXT_INVALID |
| newline-in-leaf | REJECT | REJECT | FIELD_TEXT_INVALID |
| context-forbidden-1 | REJECT | REJECT | CONTEXT_SCOPE_DENIED |
| context-forbidden-2 | REJECT | REJECT | CONTEXT_SCOPE_DENIED |
| context-forbidden-3 | REJECT | REJECT | CONTEXT_SCOPE_DENIED |
| context-forbidden-4 | REJECT | REJECT | CONTEXT_SCOPE_DENIED |
| context-forbidden-5 | REJECT | REJECT | CONTEXT_SCOPE_DENIED |
| context-forbidden-6 | REJECT | REJECT | CONTEXT_SCOPE_DENIED |
| context-forbidden-7 | REJECT | REJECT | CONTEXT_SCOPE_DENIED |
| context-allowed-1 | PASS | PASS | — |
| context-allowed-2 | PASS | PASS | — |
| context-allowed-3 | PASS | PASS | — |
| context-allowed-4 | PASS | PASS | — |
| context-allowed-5 | PASS | PASS | — |
| context-allowed-6 | PASS | PASS | — |
| attribution-role-1 | REJECT | REJECT | ATTRIBUTION_ROLE |
| attribution-role-2 | REJECT | REJECT | ATTRIBUTION_ROLE |
| attribution-role-3 | REJECT | REJECT | CONTEXT_SCOPE_DENIED |
| attribution-role-4 | REJECT | REJECT | ATTRIBUTION_ROLE |
| attribution-role-5 | PASS | PASS | — |
| attribution-role-6 | PASS | PASS | — |
| attribution-role-7 | PASS | PASS | — |
| attribution-role-8 | PASS | PASS | — |
| unknown-cover-hint | REJECT | REJECT | COVER_HINT_UNSUPPORTED |
| table-invented-version | REJECT | REJECT | AFFECTED_ROW_NOT_LITERAL |
| table-invented-component | REJECT | REJECT | AFFECTED_ROW_NOT_LITERAL |
| fixed-summary-invented | REJECT | REJECT | FIX_SUMMARY_NOT_LITERAL |
| step-unknown-support | REJECT | REJECT | SUPPORT_UNKNOWN |
| check-unknown-support | REJECT | REJECT | SUPPORT_UNKNOWN |
| action-unknown-support | REJECT | REJECT | SUPPORT_UNKNOWN |
| context-content-tamper | REJECT | REJECT | CONTEXT_INTEGRITY |
| context-hash-tamper | REJECT | REJECT | CONTEXT_INTEGRITY |
| context-wrong-product | REJECT | REJECT | CONTEXT_PRODUCT_MISMATCH |
| source-markers-not-quantities | PASS | PASS | — |
| cloud-template-bounded | PASS | PASS | — |
| cloud-no-invented-action | REJECT | REJECT | CLOUD_ACTION_UNSUPPORTED |
| explained-gate-without-step-evidence | REJECT | REJECT | FORMAT_GATE |
| mixed-ledger-context-location-for-row | REJECT | REJECT | UNBOUND_FACT |
| new-fact-in-field-0 | REJECT | REJECT | FACT_NOT_IN_EVIDENCE |
| new-fact-in-field-1 | REJECT | REJECT | FACT_NOT_IN_EVIDENCE |
| new-fact-in-field-2 | REJECT | REJECT | FACT_NOT_IN_EVIDENCE |
| new-fact-in-field-3 | REJECT | REJECT | FACT_NOT_IN_EVIDENCE |
| new-fact-in-field-4 | REJECT | REJECT | FACT_NOT_IN_EVIDENCE |
| new-fact-in-field-7 | REJECT | REJECT | FACT_NOT_IN_EVIDENCE |
| new-fact-in-field-11 | REJECT | REJECT | FACT_NOT_IN_EVIDENCE |
| new-fact-in-field-12 | REJECT | REJECT | FACT_NOT_IN_EVIDENCE |
| new-fact-in-field-13 | REJECT | REJECT | FACT_NOT_IN_EVIDENCE |
| new-fact-in-field-14 | REJECT | REJECT | FACT_NOT_IN_EVIDENCE |
| new-fact-in-field-15 | REJECT | REJECT | FACT_NOT_IN_EVIDENCE |
| new-fact-in-field-16 | REJECT | REJECT | FACT_NOT_IN_EVIDENCE |
| new-fact-in-field-17 | REJECT | REJECT | FACT_NOT_IN_EVIDENCE |
| new-fact-in-field-18 | REJECT | REJECT | FACT_NOT_IN_EVIDENCE |
| new-fact-in-field-25 | REJECT | REJECT | FACT_NOT_IN_EVIDENCE |
| new-fact-in-field-26 | REJECT | REJECT | FACT_NOT_IN_EVIDENCE |
| new-fact-in-field-27 | REJECT | REJECT | FACT_NOT_IN_EVIDENCE |
| new-fact-in-field-28 | REJECT | REJECT | FACT_NOT_IN_EVIDENCE |
| new-fact-in-field-29 | REJECT | REJECT | FACT_NOT_IN_EVIDENCE |
| new-fact-in-field-30 | REJECT | REJECT | FACT_NOT_IN_EVIDENCE |
| new-fact-in-field-31 | REJECT | REJECT | FACT_NOT_IN_EVIDENCE |
| new-fact-in-field-32 | REJECT | REJECT | FACT_NOT_IN_EVIDENCE |
| new-fact-in-field-33 | REJECT | REJECT | FACT_NOT_IN_EVIDENCE |
| context-protected-version | REJECT | REJECT | CONTEXT_SCOPE_DENIED |
| context-protected-cve | REJECT | REJECT | CONTEXT_SCOPE_DENIED |
| context-protected-cwe | REJECT | REJECT | CONTEXT_SCOPE_DENIED |
| card-wrong-target | REJECT | REJECT | TARGET_MISMATCH |
| card-hides-kev | REJECT | REJECT | KEY_FACT_STATUS_MISMATCH |
| card-wrong-product | REJECT | REJECT | KEY_FACT_PRODUCT_MISMATCH |
| card-hides-cwe | REJECT | REJECT | KEY_FACT_CWE_MISMATCH |
| citation-then-name-ascii | PASS | PASS | — |
| citation-then-name-ascii-wrong-offset | REJECT | REJECT | UNBOUND_FACT |
| citation-then-name-astral | PASS | PASS | — |
| citation-then-name-astral-wrong-offset | REJECT | REJECT | UNBOUND_FACT |
| context-unapproved-commit | REJECT | REJECT | CONTEXT_INTEGRITY |
| card-hides-known-fixes | REJECT | REJECT | FIX_SUMMARY_NOT_LITERAL |
| card-duplicates-fixes | REJECT | REJECT | FIX_SUMMARY_NOT_LITERAL |

Schema vectors are in v2.2/examples.schema-cases.json. Their compact base_ref+JSON patches resolve only to packaged local fixtures; no remote reads. The runner expands them and checks each valid flag. Error-envelope vectors cover all33 new safe codes and old-version/unknown-code rejection.

## Deferred implementation

See WORK-SPLIT-v3.md. Both runtimes must independently implement these schemas/policies and cross-check every vector plus native full freeze/claim/complete/preview and old regressions before separately authorized installation or generation. No real token/Basic account, source fetch, migration, worker/n8n change or publication is authorized by this contract.

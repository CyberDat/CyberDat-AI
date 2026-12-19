# Story validation .8 — separate cover line

Release: `c2-story-validation-20261218.8`. This is a compatible extension of protocol 2.4 / document 5 / c2-facts/12. Snapshot release `c2-story-20261215.6` is unchanged. Existing documents, inputs, hashes and snapshots are not rewritten.

`document.cover_line` is an optional string for legacy compatibility. Updated workers MUST produce it for new stories; omission is accepted only for legacy compatibility. It is 1–60 Unicode code points including citation markers, a single line without ellipses, HTML delimiters or blank text. After resolving permitted fact placeholders and removing citation markers, the visible line must also be nonempty and at most 60 code points. These are normative values in `validation-rules.json` and `document.schema.json`, checked for agreement.

It is a factual field, checked exactly like `/hook`: source markers, attributions, role restrictions, citation support, protected facts and fact bindings all apply at `/cover_line`. The target product is not mandatory here because the compositor displays it separately. The existing mandatory product in the article hook and cover.hook is unchanged. The field does not contribute to article word count. `{{affected_table}}` is prohibited, as in the hook. Null, numbers, arrays and overlong raw values are INVALID_SCHEMA; an empty/invalid visible line is FIELD_TEXT_INVALID. All other refusal codes are inherited from hook validation.

For composition, VPS uses the validated rendered cover_line. If it is absent, it uses the visible hook only when that complete hook fits 60 code points. Otherwise the editor field is empty with an explanation. The compositor must not truncate a claim or manufacture a new one. An existing explicit editor line on the current document takes precedence, preserving manual review.

A background selection automatically builds the cover when a valid line is available. The editor reviews it and separately approves the final cover. Missing line or layout/storage errors leave approval blocked with actionable guidance. Manual line editing/rebuild remains available. No cover or article is automatically approved or published.

Worker change: adopt the optional field in generation/repair and validate it with the same factual field rules, including attribution/bindings at /cover_line. VPS change: schema, reference parity, factual field registration and compositor preference. No queue migration or evidence re-freeze is required.

# C2 story 20261215.6

Protocol 2.4, document 5, c2-facts/12. Pin this release on both sides before claiming. Older frozen inputs and receipts retain their original revision.

## Entity identity and claim evidence

This section supersedes the general location sentence in STORY-v4.md for ordinary ledger names. An ordinary name identifies a person, organization or product in the scoped snapshot. Require an exact document span, matching fact ID, valid zero-based location index, matching source and fragment pointer, valid Unicode offsets and matching canonical literal. Prefer a cited occurrence. A different valid occurrence in the same snapshot is sufficient for identity. This allows a KEV citation to support exploitation even when that fragment identifies the product only by CVE.

Each factual claim independently requires a marker and supporting fragments in its own field. Name identity grants no support for the claim. Preserve topic and CVE scope, source roles, context restrictions, placeholders and attribution checks. Identifiers, including bulletin identifiers, and other protected atoms still require local attribution. An invalid binding fails with UNBOUND_FACT.

## Freeze

After scope selection and approved context injection, index existing non-identifier name aliases across all frozen source fragments, including vendor advisories. Use NFC, ASCII case folding, collapsed ASCII whitespace and whole word boundaries (letters, combining marks, numbers and underscore). Index nested names independently. Append missing occurrences in source, fragment and original code-point order. Preserve existing positions and IDs. Deduplicate by fact, pointer and span. This creates no new entities. Approved context integrity and the original source bytes remain mandatory.

Allow up to 1000 locations per entity (zero-based index through 999), within the unchanged total job byte limit. Fail closed on overflow. A new snapshot is required to change this index.

## Conformance

Run validate.py and the server matrix. examples.worker-replay.json contains the complete synthetic document and provenance from worker b8fd098's recorded public model responses. story_parity.py binds this to the current public cycle and varies every location, missing binding and offset. Compare independent Python and PHP decisions on full requests. Private pilot inputs and outputs stay local.

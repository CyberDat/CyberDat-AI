# C2 v2.1 — topic-scoped evidence before freeze

Normative review contract, 6 December 2026. Parent `3a485d743bbcfe3ebc8438f906d5664129cf2c78`. Specification and synthetic vectors only: no deployment, refreeze, queue operation, source request or generation is authorized here. The owner described batch-1 drafts as checked cards rather than articles; this revision improves the permitted inputs and explained format without claiming semantic truth verification.

## Boundary and authority

Research retains original records, full multi-CVE relationships, payloads, checkpoints and summaries. Selection for one editorial job belongs to C2, before freeze. A multi-CVE source is valid Research data; matching one CVE does not authorize all of that source for one article. No Research collector or schema change is required by this contract.

For news/vulnerability jobs, `brief.target` MUST contain one uppercase target CVE and the exact reviewed product name. Vendor is an exact reviewed name or null when not evidenced. The same object MUST equal `evidence_snapshot.scope.target`. These are selection keys, not independent fact authority: their spelling/identity must be supported by selected source text or target-keyed structured metadata. A missing/conflicting target blocks freeze. This revision does not guess the vendor from the URL, notification, model or product name. General non-CVE formats retain target=null and their existing restrictive gate; they are not enabled by this change.

Three separate artifacts exist:

1. **Audit input**, VPS only: original bounded Research/enrichment text and structured data, source version hashes, extraction/selection annotations, original offsets, excluded units and safe reason codes. Complete here means the complete stored input available to C2, not a claim that an RSS summary is the complete remote article. Never replace a complete-source claim with a clipped summary. Private credential-like strings are redacted before persistence; store a digest rather than a secret-bearing raw response. Existing editorial-history capacity and access controls apply; no unbounded new archive/timer or deletion policy is authorized.
2. **Generation snapshot**: only accepted topic-scoped text/structured fragments and provenance. The worker does not receive excluded text, full audit contents, or an audit download capability. `scope.audit_sha256` commits to the private audit manifest; a digest confers no factual authority.
3. **Reference links**: `reference_links[]`, described below. A URL is a pointer, never article evidence by itself.

The audit manifest is canonical JSON with selection policy, target, original source/version digests, received/extracted text digests, source-locator/code-point spans of selected units, transformed structured-field paths, excluded-unit reason codes and resulting fragment IDs/digests. SHA256 is over JCS bytes. Raw audit text is stored separately from this manifest under the same access/capacity boundary. No audit prose can be a fact location.

## Deterministic selection procedure — c2-evidence-scope/1

1. Start with the human-approved primary Research record and exact source versions. Candidate related sources may be found by the existing CVE join, but are not yet approved model evidence.
2. Preserve paragraph/list-item boundaries while extracting an article. Do not first flatten a multi-item bulletin into one undifferentiated string. A candidate unit is a single original paragraph/list item, or a bounded block under an explicit CVE/product heading. Selection annotations must identify exact original code-point spans and a source locator; no LLM paraphrase or reconstructed sentence is permitted.
3. Accept a unit only when its reviewed subject set is the target CVE/product. A literal target CVE in a uniquely scoped item qualifies; a CVE-free paragraph requires a verified target-only heading/advisory context and product association. Product co-occurrence alone, a generic shared heading, or textual proximity is insufficient. Product aliases must be exact source-bound reviewed aliases, not open-ended NER.
4. If a candidate unit contains any foreign CVE, inseparable discussion of other products, conflicting identity, missing boundaries or ambiguous inherited scope, exclude the whole unit. It may be replaced only by a smaller **original, independently bounded and unambiguous** item/paragraph. Do not delete the foreign words from a sentence or stitch noncontiguous spans into a new claim. If no such unit exists, leave the source as an audit/reference item and record why.
5. Restrict structured arrays and maps identically. Keep only the exact target CVE entry. Keep CVSS/CWE/version/action data only when its explicit key/association identifies that target. Unkeyed shared metrics or actions from a multi-CVE source are excluded; never copy a shared score onto the target. Preserve the original structured input and selected JSON paths in the audit.
6. Apply the same scope filter to human name annotations. An annotation is eligible only inside an accepted unit; then recompute its location in the new fragment and apply the existing full-name/longest-alias rules. Pilot-wide lists of vendors/products must not authorize unrelated spans. Overlap coalescing cannot cross a rejected unit, source or field.
7. Build the ledger **only from selected `fragments[].text`**. Source publisher/title/authors/timestamps are provenance, not additional fact sources in v2.1. In particular a title saying “Adds 10…” cannot authorize ten as an article quantity. A needed metadata fact must be represented explicitly as an accepted target-scoped fragment, with its original locator. Neither URLs, links, excluded text, target/guidance nor audit hashes supply facts. Ledger pointer syntax is restricted to `/sources/N/fragments/M/text`.
8. Re-run the sufficiency gate on the actual selected fragments. An earlier unscoped gate PASS is not reusable. Freeze only if selected evidence supports the chosen format. Incomplete/ambiguous evidence yields a narrower permitted news_brief or EVIDENCE_INSUFFICIENT; never fill a missing claim with source-independent prose presented as a fact.
9. Assign new S/E/F IDs, recompute original-to-fragment offsets, validate every source-bound alias and Unicode code-point binding, verify source/retrieval/detector provenance, then compute evidence_sha256 and input_sha256 over the final v2.1 objects. Arrays retain order; no Unicode normalization of JCS bytes. Validate all byte/depth limits before granting a lease.

Safe exclusion reasons: `FOREIGN_CVE`, `FOREIGN_PRODUCT`, `AMBIGUOUS_SCOPE`, `NO_TARGET_UNIT`, `UNKEYED_METRIC`, `ANNOTATION_OUT_OF_SCOPE`, `SOURCE_TRUNCATED`, `SOURCE_IDENTITY_CONFLICT`, `INJECTION_FINDING`, `DETECTOR_UNAVAILABLE`. They belong to the private audit, not a raw-text worker error. Existing public API code EVIDENCE_INSUFFICIENT applies when no permitted format remains. No new public worker route is introduced.

The scope assessment is deterministic source-bound editorial preparation, not a new semantic classifier. When the source lacks reliable structure/annotations, it fails closed for generation. A future automatic segmenter must pass the shared scope vectors and an independent multilingual/markup corpus before installation; its existence is not claimed by this document.

## KEV notes and NVD reference links

Extract public HTTPS links from `payload.cisa_original.notes` and `payload.references` respectively. Preserve them in `snapshot.reference_links` with id, owning snapshot source_id, origin (`kev_notes` or `nvd_references`), exact safe URL, retrieval state and nullable bulletin_source_id. Deterministic order is source order, then original appearance order; merge identical URLs only within the same source+origin and preserve different origins. Do not recursively follow links.

Apply the existing public/sensitive-URL policy: no credentials, tokens, private hosts/addresses, executable schemes or secret-bearing query parameters. Reject an unsafe URL with a safe audit reason; do not silently rewrite an unsafe URL into a different purported source. An otherwise public non-allowlisted URL may remain link_only, but is not fetched. Maximum 100 reference records and existing 240,000-byte job budget apply; exceeding the budget blocks freeze rather than silently dropping links.

`link_only`, `failed`, `rejected` imply bulletin_source_id=null. `received` requires an existing vendor_advisory source whose final_url matches the validated retrieval lineage; it is not set by the worker. Reference IDs are not S/E/F IDs, cannot occur in fact locations/bindings, and cannot be passed as a used source fragment. A link-only reference may be displayed separately as “Reference link — text not retrieved”; it must not be described as read or checked. A source text is cited through document.sources and its real selected fragments.

## Freeze, replay and histories

All #5–#7 and older snapshots/results remain immutable under their original contract. This revision does not refreeze, delete, requeue, migrate or change them. New v2.1 selections create a new audited revision/job through the existing human boundary. Claim/complete recheck exact versions and current eligibility without silently substituting newer source text. Unsupported v2.0 peers fail negotiation; no downgrade or conversion of an active lease. Existing auth, pause/drain, lease, idempotency, rate and publication boundaries remain intact.

## Ownership

- Codex / C2 VPS, only after later implementation permission: scoped adapter, reference projection, bounded enrichment, detector gate, audit/freeze/gate/schema enforcement. No Research modification is required for this first solution.
- Research owner / ChatGPT: optional future structured bulletin units and normalized notes references, preserving complete Research records and every original CVE relationship. Separate task/approval.
- Claude Code / PC worker, after contract review: v2.1 negotiation, explained template, all-field c2-facts/5, attribution rendering and honest link-only labeling. No browsing/fetch or self-expanded evidence on PC.
- Owner: approve this contract and later implementation/installation/pilot separately; review source associations and every draft. No article publication is authorized.

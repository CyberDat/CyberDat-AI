# c2-context/1 — owner-approved product sources

Normative data are `schemas/content-agent-c2/contexts/{drupal-core,xen-orchestra,azure-api-management}.json`, registry.json and annotations.json. The three text records reproduce the owner's7December text, without additions or meaning changes. after_patching for Drupal remains a **post-patch verification procedure**, not evidence that a CVE fix works. Xen's why_it_matters describes general control architecture, not proof this CVE compromises every host. Microsoft's how_fixes_work describes platform maintenance generally, not a CVE-specific action or fix.

## Provenance and loading

Only the VPS loads matching records from its pinned approved release; the worker never supplies or fetches one. Exact key/record revision, repository path, release Git commit, raw-file SHA256, canonical-record JCS SHA256 and approved annotation-file SHA256 are frozen. Registry names the approved display_name and exact reviewed target aliases. Those aliases are mapping metadata, not extra fact authority: the primary CVE/product identity still needs selected official evidence. A guessed/fuzzy match is not allowed. Changing text/aliases/annotations needs an owner decision and record/policy version; never silently edit a frozen snapshot.

Records do not include their own future Git commit (that would create a circular hash). The operator sets context_provenance.git_commit to the approved release commit containing the record; examples explicitly use a synthetic commit identifier, not a claim that it exists. Re-encoding JSON changes file_sha256 but not necessarily canonical content_sha256; both must match the pinned registry. Governance approval dates, filenames, aliases and commit hashes are provenance only, never article dates, versions or facts.

Snapshot source role is **cyberdat_context**; source type is identified by that discriminator and context_provenance.policy=c2-context/1. URL=null: no invented public page, HTTPS request or scraped “vendor” identity. Publisher label is CyberDat owner-approved context; content_level=summary, content_truncated=false, vendor_bulletin=null. One source per job, with complete selected record fields as literal fragments and field_map→about/check_version/check_exposure/why_it_matters/how_fixes_work/after_patching. Display [n] as a local owner-approved context reference with key/revision and no fabricated external link.

Owner approval does not disable plaintext checks, pinned PID or the source/worker no-execution boundary. Future implementation must pass all context strings through normal inert-source/PID checks before selection/freeze. A source-injection/string change fails hash/approval checks rather than being trusted as a new context revision. No network-domain exception is created.

## Allowed authority

- about_product: only about/why_it_matters/how_fixes_work, retaining qualifiers.
- how_to_check: check_version/check_exposure/after_patching, only for this product. Procedures remain quoted/inert; source commands are never executed by either side.
- General product clauses in headline_hook/dek/TLDR/product identity/what_happened/cover: only product_context claims from about/why_it_matters/how_fixes_work. An attribution must isolate this general clause; another attribution to a primary passage is required for a CVE impact or consequence.
- Never versions, affected scope, a CVE/CWE identifier, exploitation, specific-CVE impact, attack mechanism, fix or workaround. In a table every cell, including the component label, must use the matching vendor row, not a context location of the same name.
- Context kind=version/cve/cwe can never authorize output, even in a nominally generic field. The product label v2 in the approved Azure text is a service-tier **name**, not proof of version2.0 or a CVE's affected generation.
- The exact Azure cloud-action-unknown template has the narrow Microsoft-name exception in ARTICLE-v3; no procedural/quantity/claim exception follows.

Context facts enter the ordinary ledger with original field/fragment code-point locations. Plain lower-case vocabulary remains free under the old scanner; this is not a closed302-word lexicon. Forty reviewed literal name/interface-label spans in annotations.json cover owner-provided product/component/interface terms (including PHP, About, Reports, Status report and APIs). They are source-bound product-name annotations, not new global caps exceptions or an entity dictionary for other articles. Numeric user1 comes from the approved after_patching text and is usable only for that check. Existing c2-caps/2 is byte-for-byte unchanged.

Both sides verify record/hash/field-map/annotation spans and location_index; selecting a context location of a mixed fact is still context-restricted. Neither an ordinary fact ID nor a citation to some vendor source elsewhere can launder context into an affected version or impact. These source-role checks are independent of lexical membership and independent of worker PASS flags.

Missing/changed record→CONTEXT_REQUIRED/CONTEXT_INTEGRITY; wrong key/target→CONTEXT_PRODUCT_MISMATCH; forbidden field/kind/claim→CONTEXT_SCOPE_DENIED. No worker auto-approval, model-generated context, URL fallback or silent unsupported source is allowed.

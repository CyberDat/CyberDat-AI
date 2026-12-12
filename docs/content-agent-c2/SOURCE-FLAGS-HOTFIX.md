# Source flags and pre-claim validation — 12 December 2026

The pilot revealed nullable legacy clipping metadata in frozen C2 sources. The unchanged contract's independence oracle counts a source only when content_truncated is exactly false. A schema-valid null therefore allowed an inconsistent admission plan to reach the worker.

The C2 snapshot projection now always emits a boolean. Explicit true/false are preserved. Legacy unknown clipping is conservative true. Finite KEV/NVD structured-record projections emit false when no selected field reaches the projection cap; this does not assert availability of a full external article. KEV without official fields remains conservative. Flags of any other type are rejected. The legacy Research payload, its checkpoints and the contract are unchanged.

Snapshot validation rejects null/non-boolean with SOURCE_ORIGIN_INVALID. The 2.3 builder maps known CISA Advisories and CERT-EU source types to cert_advisory and checks the existing registry role/group and exact independent-report list with the same algorithm as reference.py. Operators must recalculate derivative admission report IDs when rebuilding an old plan; unknown RSS completeness is never silently relabelled false. Existing card/article and editorial decisions must not be upgraded automatically.

Every new claim revalidates the frozen input and snapshot before leasing. Failure persists c2_jobs.blocked, last_error=c2_needs_human_review and an audit event c2_input_blocked with system:<CODE>. No lease, attempt or invalid evidence is returned. The event stores the bounded code, not source text or credentials.

operatorRebuild is a CLI administrator operation on a paused queue, queued non-test job, no live lease and no draft versions. It uses a caller-supplied builder, normal freeze validation and one transaction. It creates a new immutable snapshot revision, clears the superseded input block through freeze, and retains previous snapshots, attempt counts/rows, receipts and audit history. Builder/freeze errors roll back the revision change. It is not a worker route.

For pilot4, rebuild only14–17 from their original reviewed prepared evidence and current server builder, keeping actual Research freshness guards. Correct the existing CERT-EU origin entry in17 to cert-eu/eu-cert and retain its original_reporting=false. Preserve the failed attempt of14. Validate resulting inputs against the unchanged job schema and exact reference independent_reports function before unpausing. Do not repair snapshots with SQL/JSON updates.

Installation scope is only includes/c2/snapshot.php, input31.php and store.php above the installed600c8729 plugin. Glass commits present in the source branch are explicitly excluded from this hotfix installation. Back up plugin and Content tables, verify restore and SHA256, install only those three files, then use operatorRebuild and normal freeze. No migrations, web-server configuration, worker token, model, contract, theme, Research, map or schedule changes are required.

Tests exercise unknown/explicit/cap-boundary flags; real target-specific KEV fixtures; null rejection at freeze and before claim with a recomputed valid input hash; committed block/audit with no attempt; immutable rebuild, attempt-history preservation and rollback; previous2.1/2.2/v1 queue regressions. Live pilot generation remains the owner's worker task.

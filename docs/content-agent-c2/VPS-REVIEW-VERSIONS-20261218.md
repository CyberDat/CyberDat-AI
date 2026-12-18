# Current draft review and direct article approval

The owner-approved review path is: choose a background, build the cover, approve the final cover, explicitly approve the article. `draft_ready` now permits the human `approved` transition alongside `in_review`; the existing admin permission, nonce, revision, current Research evidence and latest-version illustration/cover guards remain in force. A blank Human decision still does nothing. No worker route gains approval rights.

The queue renders one current saved version as the review target in Draft Ready, In Review and Approved. Earlier versions are inside a separate, closed history; each remains explicitly archived and uses its own immutable evidence. Current illustrations and cover approval are never applied to an earlier version. Opening the history does not open its saved article automatically.

`Automatic` is a requested cover template. `plain` is a valid resolved template when Glass has insufficient facts. Article approval depends on integrity and editor approval of the current cover, not on selecting Glass.

Regression tests use only synthetic data and a separate local database: cover/editor workflow 88 checks, admin rendering 57 checks. The version test covers direct approval of version 1, rejection of a version 1 cover for version 2, version 2 selection/build/cover approval, preservation through In Review, explicit article approval, unchanged versions and no WordPress publication. Native browser tests cover Draft Ready and In Review at 390/1280px in Chromium, Firefox and WebKit in CI. Read-only rendering must not alter jobs, choices or cover files.

Deployment changes only `includes/contracts.php` and `includes/admin.php`, with a verified backup and SHA256 checks. No schema migration, queue action, cover rebuild, editorial decision, WordPress preview write or service reload is performed during installation. Protocols, document schemas, factual policy and worker code are unchanged.

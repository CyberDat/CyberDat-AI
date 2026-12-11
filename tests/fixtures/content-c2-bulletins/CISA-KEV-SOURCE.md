# Target-specific CISA KEV test records

Byte-identical copy of workers/content-c2/e2e/fixtures/cisa-kev-targets.json from worker commit 12633ca84cff5bf5c0fe5693c005b9c223e36d7d. Git blob:60812dfadbf6119923cc0a6d353c953e1b3528a9. SHA256:84477acc91380e097d8c50bf02ed6f14d0d8e7534a838c5117ef3420fa672fa8.

The embedded public-feed metadata and official entry fields are preserved. No live feed request is made in tests. Both native freeze suites use the matching target record, original title/description/dateAdded and cveID; source identity and content hash are record-specific. Midnight in published is only the existing fixture convention for the catalog calendar day, never a successful-sync timestamp. Negative tests reject selection with a different target CVE. Full requiredAction/notes stay original audit data; this test does not grant those fields vendor-fix authority.

No plugin, worker, contract, model budget or staging configuration change.

# Research shelves (staging only)

Policy data: `wp-content/plugins/cyberdat-research/includes/shelves.json`.
The sum of normal quotas is 11400 and of reserved quotas 600; the sum is
12000, including overflow. The global and NVD constants are unchanged.

| Sources | Normal records each | Reserve each |
| --- | ---: | ---: |
| CISA KEV | 3000 | 50 |
| CISA Advisories, CERT-EU, Microsoft | 1000 | 50 |
| arXiv, Crossref | 1000 | 10 |
| Five news feeds | 300 | 10 |
| BSI, Cisco PSIRT, MS Security, Project Zero, Unit 42 | 110 | 10 |
| Other supported vendor/research feeds | 75 | 10 |
| Other academic/unverified channels | 25 | 10 |

Normal byte budgets are quota × 16 KiB, or × 32 KiB for the three official
advisory feeds. Reserve budgets are reserve × 128 KiB. These are **logical**
bytes: item payload, reasons, source ID/URL, discovery metadata, aliases,
CVEs/categories and a 1 KiB row/index allowance. InnoDB physical allocation
can retain its high-water mark; it is not claimed to shrink on DELETE.

## Ordering and integrity

Hard protection: current active KEV; editorial status/history, manual
priority/approval/classification/grouping; C2 direct research references,
shared assigned topics and research identities in historical job inputs,
briefs, frozen snapshots and version documents. Dependency read failure
fails closed. Source ingestion and C2 selection locks, plus item/discovery
row locks, cover retirement and commit. Source-fetch HTTP rules are unchanged.

Unprotected Crossref older than 12 calendar months retires first. Other
victims are oldest publication first, with KEV-linked/referenced records
last. A large fresh batch also retains its newest eligible records. Required
byte release rounds up to 10 KiB and retires whole records. Other sources
are never considered victims. Shared identifiers remain while a surviving
publication uses their topic.

The existing private archive lifecycle budget applies. Before each DELETE,
a gzip JSONL archive of exact rows is fsynced, SHA256 checked and restored
into temporary tables; every field and the content hash are compared. Any
failure rolls back SQL. No existing protected row is deleted. A brand-new KEV entry that cannot fit is archived before the insertion transaction commits, with the full official catalog still retained and a retry marker; existing active KEV rows stay in place. Archive capacity or I/O
failure fails closed rather than losing incoming data or advancing a source
checkpoint without durable storage.

## Protected capacity and replay

Source Registry shows normal/reserved row and byte budgets, use, overflow
and pending count. A protected-overflow episode has one warning log entry
and a persistent visible warning, not one warning for every incoming record.

If no eligible old rows remain, the source may consume its own reserve.
If that is full too, an unprotected arrival is archived with a verified
`shelf_pending:` proof and its row IDs. The source checkpoint can complete;
the record is not silently discarded. Before a later batch, up to five
pending records from one verified archive are replayed when capacity exists.
Current rows with the same identity win, preventing duplicates/old data
from overwriting a newer import. Expired Crossref stays archived. Pending
proofs remain lifecycle references until replay completes. Archive storage
has its existing finite capacity; exhaustion is an explicit error.

## Installation and rollback

Take a plugin and full database backup and verify recovery first. Compare
the live Research plugin against b34b52e; stop on drift. Do not install
17:30–end of the C2 run after 18:30 or during an active C2 job. Run a private
read-only plan with counts/bytes/protected IDs. Install only Research, lint,
invalidate its OPcache, then reconcile non-NVD shelves under the ingestion
and C2 selection locks in **one transaction**. Each archive is verified
before removal. No migration or source-enabling change is required.

On an apply exception, SQL reconciliation rolls back as a whole; restore
the previous plugin and invalidate its OPcache. After a successful commit,
recovery is selective from the verified archives/Research backup, never a
full staging database restore over C2. Preserve active KEV and all protected
C2 records and decisions. Never install cancelled da17ba2.

Tests: `php tests/research-shelves.php`; isolated MariaDB integration uses
`tests/research-shelves-db.php`, synthetic data and the existing archive
guard isolated-test namespace. CI also runs existing fast tests/PHP lint and
secret scan. Real source content/reports/backups are private and not in Git.

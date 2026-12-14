# VPS Stage B — branch-only implementation

Base: efeac30d0ec532311672954ca5d7017c2c32d03d; new contract profile c2-story-20261214.2. No installation, migration, credentials, queue operations, publication, worker/n8n change or live source retrieval is performed by preparing this branch.

## Reused components

Existing queue, immutable snapshots/versions, lease/heartbeat/attempts, idempotent validate/complete, token scopes/revocation, source selection/audit, C2 enrichment cache/backoff/seals, robots, DNS pinning, PID, private image decode/upload/selection, owner cover approval, previews and publication holds are reused. The new profile changes decisions only for explicitly selected protocol2.4 jobs. Old2.2/2.3 remain served. Validated warning metadata is saved in quality; rejected text still does not create a version.

`story-input.php` derives an immutable support/facts/admission package from the reviewed scope/lineage plan. It does not invent an independence classification or a version parser for an unknown publisher. A future creator uses the existing owner freeze command with `--protocol=2.4 --article-plan=...`. A card verdict refuses a prose assignment and keeps the existing Threat Intelligence card. After the failed freeze transaction rolls back, the owner CLI records the card decision/reasons in the existing job/audit rows, blocks any old C2 assignment, and preserves snapshots/versions/attempts. The admin screen shows that decision even when no snapshot was created; no orphan placeholder snapshot or new table is used. The review screen exposes the new eligibility reason without rewriting older decisions.

`story.php` checks the new document independently of the worker. Normative JSON comes from the contract bundler and hash manifest. Numerical cells are generated in `story-render.php`; model prose cannot provide version/dates/scores. The same renderer serves review and WordPress previews. Accepted warnings are escaped yellow marks. Source/dictionary owner actions live in `story-admin.php` and use WordPress permissions, nonce, saved version/hash and a bounded private atomic data+audit file. They never transition an article to approved.

The shared HTTP transport has an overridable permitted-host provider; the original vendor transport still returns only its original host set. The new Story transport takes only owner-selected entries, checks exact hosts/paths before every request, and retains the existing HTTP safety/PID/robots/DNS controls. Generic HTML extraction fails closed where a source needs a new adapter. Source-specific metadata preserves researcher/CERT/vendor roles.

## Future installation, only after owner review

1. Review updated model scenarios/warnings and lexical citation support. Provide the two local approved Markdown exemplars for an editorial comparison. Run independent worker2.4 parity, including the normative full-document and role/schema matrices.
2. Verify actual installed base and Git/CI; create a plugin + Content-table/related-preview backup and test restoration. No full theme replacement, source synchronization, test data or production action.
3. Provision `/var/lib/cyberdat-staging/content-c2/editorial` with0700 under the C2 service account, with JSON/lock0600; verify PHP-FPM access and atomic writes. No secret is needed in this file. No database migration is introduced by this release; verify existing schema dry-run is still empty.
4. Install only the reviewed changed plugin files and generated runtime resources. Old contexts, source snapshots, versions and test-only slot reservations remain intact. No timer or Nginx change is part of this implementation. Existing worker routes are reused; verify the2.4 response and old2.2/2.3 responses through actual HTTPS.
5. Owner selects exact source registry entries and common terms in the admin UI. Separately authorize the matching narrow staging-safety exception for the new source subset and this enrichment code path. No global outbound access, wildcard host or redirect exception. An admin selection alone does not bypass staging safety.
6. Controlled read-only live retrieval probes per source family, without generation or queue unpause. Keep unavailable sources link_only/error. Then a separately approved pilot may exercise2.4 text and existing illustration profiles. No automatic publication approval is implied.

Rollback: hold only affected new-profile jobs, restore the verified plugin/resources and private policy data if changed. Preserve immutable versions/audit, existing drafts, approvals and slot holds. Do not restore the full database or alter Research/Map/timers. Any queue/release change needs its own owner scope.

## Verification limits

Offline source fixtures prove controls and parser decisions, not live reachability or new publisher layout coverage. Citation token/polarity checks are not a general natural-language entailment model. Scenarios accept model text under a conservative effect/modal filter, with template fallback after two failed repairs. New technical terms can warn; recognized entities remain blocking. The owner Markdown examples were not found on VPS/in the accessible worker tree; style comparison remains UNVERIFIED. No claim is made that synthetic 600–900-word fixtures demonstrate editorial quality.

Wake-watch rollout additionally needs its private directory, reviewed timer/CLI user and notifier update. No live timer, secret or private state is created by this branch. See WAKE-WATCH.md.

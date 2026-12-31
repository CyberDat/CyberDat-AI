# Owner-approved publication slots

This module is separate from the generation protocol. Protocols 2.2/2.3, the worker, fact policies, Research and illustration upload limits are unchanged. No worker credential can approve or publish.

## Calendar and ownership

- Daily default slots: **08:00, 11:00, 14:00, 17:00, 20:00 Europe/Berlin**, including weekends. The server and WordPress default timezone do not affect the calendar. The owner can change the times in Publication schedule → Slot settings.
- The owner's button on the card of a ready article (`includes/one-button.php`) approves the cover, approves the article and reserves in one transaction, from `draft_ready` or `in_review`. Version, text hash and cover signature come with the form; anything else than what was on the screen is refused.
- Successful owner approval of a real, verified latest draft reserves the first **strictly future** unoccupied slot. Approval, the frozen publication payload and the reservation commit in one existing Content transaction. A global database advisory lock serializes approvals, moves, cancellation and publication; a unique UTC slot key independently prevents two reservations.
- Owner means a logged-in WordPress user with both `manage_options` and `publish_posts`. Existing illustration/editor permissions are unchanged. Approval is still the existing human transition; its current-evidence and approved-cover checks are retained.
- A version-pinned snapshot, document, approved hero/social file hashes, category and approver identity are stored in the additive `cdca_publications` table. Source or model changes cannot substitute a different draft at publication time.
- Nonexistent local times at the spring clock change are skipped. A repeated local time at the autumn change offers one slot. The database stores UTC timestamps and the UI always displays the Berlin timezone abbreviation.
- Changing the configured times affects **new** approvals. Existing reservations keep their explicit times. The horizon for choosing a free slot is 90 days; a full calendar refuses approval without losing the previous review state.
- Previously approved jobs are not imported automatically. The card offers them Publish now and Cancel. TEST/mock jobs cannot enter this publication path.

## Controls

Publication schedule shows pending articles first. History is collapsed. Dragging a card onto a free slot submits the same nonce-protected, revision-checked form as the mobile Move selector. Occupied, arbitrary, past and stale destinations are refused. There is no implicit swap or overwrite of another reservation.

Remove from publication works only before publication, including a failed publication. It frees the slot and returns the job to `in_review`; later publication requires a fresh owner approval. Moving an already due reservation is refused; it can still be cancelled until the publisher acquires the transaction lock.

Publish now is available for every approved article (owner, 31.12.2026). One without a reservation is checked against its source, frozen and released in one transaction; one that failed gets a second try. In Publication schedule a separate unchecked confirmation box is required and rechecked by the server; on the card of the queue the press itself is the decision. A publication at once does not consume its previously reserved future slot.

Other direct WordPress publish/schedule attempts on posts marked for this module remain draft. Old C2 preview posts keep their existing draft-only fence. Publication posts are separate, with exactly one publication record/post per job; old preview URLs and review history remain intact.

## Autonomous server runner

Install the provided `cyberdat-content-publications.service` and `.timer` as a **new, separate** staging timer. It runs `wp cyberdat-content publication-tick` once per minute under `cyberdat-staging`, with an independent timeout, no internet address families, and no PC/worker/model dependency. It neither changes nor invokes Research, map or C2 generation timers. The alert spool is the only explicit filesystem write allowance in its systemd sandbox.

Each due reservation is rechecked: feature enabled, job still approved, original approver still authorized, latest version/hash unchanged, immutable payload hash and both approved cover files valid. The selected private images are never made generally browseable: public hero/social responses are gated by the committed publication record and a published WordPress post. Private originals/logos/backgrounds remain private. Featured image and social metadata point to that gated server route.

Only the bounded publisher call may set the publication post to `publish`. The existing article renderer/template displays the frozen article and selected cover. Public articles omit the draft warning and technical cover controls; historical previews retain both. The caption remains `Illustration: AI-generated`. SEO settings on other posts/routes are unchanged.

After server downtime, due reservations are processed in reserved-time order, at most 20 per invocation. Reservations are not discarded or silently reassigned. A publication error rolls back database changes, retains the reservation, records `error` and a bounded reason, and enqueues `PUBLICATION_ERROR` through the existing VPS notification mechanism. It stops retrying that article until owner review; unrelated reservations continue. A competing runner/move/cancel does not create duplicates or false infrastructure alerts.

The systemd runner is intentional: WordPress's [single-event scheduler](https://developer.wordpress.org/reference/functions/wp_schedule_single_event/) relies on a request to trigger overdue events. The dedicated timer also works without site visits. Post creation uses the documented [WordPress post APIs](https://developer.wordpress.org/reference/functions/wp_insert_post/).

## Installation after pilot 4 — separate operator action

**Not installed or enabled by preparing this branch. No real approval/publication is part of the tests.**

1. Confirm pilot 4 is finished; record current plugin SHA256, queue and all timer unit hashes. Check source/CI and take a verified plugin + Content-table backup. No full database restore is part of rollback.
2. Deploy the changed plugin files atomically. No theme, Nginx, safety, worker, token or Research change is needed.
3. Run `wp --user=<owner> cyberdat-content publication-install`. The only DDL is the new Content publication table. Repeat `dbDelta(..., false)` must plan zero changes. Do not alter existing Content tables.
4. Verify the unit's PHP/WP-CLI paths and private-cover/spool access under the actual service account. Install the two new unit files, daemon-reload, start the new timer. This requires a new, explicit owner authorization for installation/sudo; earlier one-time permissions are closed.
5. Keep `cdca_publication_enabled` absent/false through initial checks. The command reports disabled and publishes nothing. Verify the new schedule page and the old previews.
6. Only after owner review, enable through Slot settings and its explicit confirmation. No existing approved jobs are retroactively queued. The first real publication still requires that article's owner approval.

Rollback: disable the publication option and stop only the new timer first. Retain the publication table/audit and all existing posts. Restore the plugin backup only after accounting for any publications already made; restoring code cannot undo public distribution. Never unpublish/delete posts, drop publication history or restore the full database implicitly.

## Acceptance

Tests use isolated WordPress/SQL, blocked network, synthetic documents and an injected clock; they do not change system time or staging data. The image/cover integration suite independently tests real sanitization and rendering; publication tests use already-approved synthetic asset fixtures.

- Calendar, winter/summer offsets, both DST transitions, occupied/full/invalid slots.
- Real SQL uniqueness/serialization; approval rollback; move, cancellation and reapproval; stale revisions; owner/nonce and worker denial.
- Autonomous due publication, repeat/idempotence, publishing at once with and without a reservation; changed payload/version/cover and post-write failure; disabled runner.
- Existing C2 preview/editor/illustration/store/v1 regressions.
- Chromium/Firefox/WebKit at 390 and 1280 px: schedule, drag form, mobile selector, confirmation, background selection, template selection, human decision; no overflow, JS errors or external requests. Screenshots are CI artifacts.

## Owner-authorized staging slot checks

`approveForSlotTest(job, revision, version, document_hash, actor)` is an owner-only WP-CLI operator method, available only on staging while autonomous publication is disabled. It delegates to the existing editorial transition under the publication lock and pins the explicitly approved saved version and hash. It does not briefly enable publication, bypass cover/evidence validation, create a version, or reset attempts. The approval is recorded at the actual decision time.

The hashed frozen publication payload contains `staging_test_only: true`. Timed publication and Publish now refuse this marker even if the global publication switch is subsequently enabled. Cancellation/reapproval preserves the marker. The schedule shows **STAGING TEST · Release blocked**, omits Publish now, and permits moving/cancelling the reservation. These test jobs, versions, preview posts and assets must not be migrated to production. Real reservations stay in place until the owner's separate cancellation instruction; cancellation acceptance uses isolated synthetic data. This mechanism is distinct from mock/is_test generation jobs.

The editorial selector, now under «Подробности», explicitly distinguishes **Queue for generation (worker)** from **Approve article & reserve next free slot** (or **Approve article (publication paused)**). A visible hint explains that a generation queue action does not approve an article and cover approval confirms only the image. Blank selection remains the required default.

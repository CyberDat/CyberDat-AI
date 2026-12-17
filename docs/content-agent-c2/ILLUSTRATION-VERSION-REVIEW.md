# Illustration picker after regeneration

Each accepted draft version has its own document hash and illustration batch. The private `selected-<job>.json` file can still reference a previous version after regeneration. That historical choice must not become the current choice, but must not hide a new version's ready variants either.

Previously, `cdca_images_controls()` found the new batch, then called the strict `selected()` reader. A previous version raised `ILLUSTRATION_NOT_READY`; the outer handler replaced the entire picker with “Illustrations unavailable”. The new files and accepted document were not lost.

The picker now requests an explicit editor-only interpretation. A previous selection is treated as “no selection for this version” only when its job/schema/version/IDs are valid and its document hash matches an actual older saved version in the same job. The stored selection is not changed. A same-version hash mismatch, foreign job, nonexistent older version, corrupt manifest or corrupt current image remains an error. Strict callers, including approval and hero resolution, keep the original version/hash/integrity requirement.

Content Queue explicitly identifies the latest saved version, opens it when reviewable, and labels older versions as archived. Only the latest reviewable version gets an illustration picker and its version-bound nonce. Existing drafts, files, selections, cover approval and editorial decisions are not modified by rendering or deployment. The owner must explicitly choose a background for the new version and approve its rebuilt cover.

The isolated WordPress regression retains a version-one selection, saves version two, uploads four complete variants/eight files, and checks that all four options render unchecked for version two. It verifies the new form's version/hash/nonce, old-version archive display, byte-for-byte preservation during rendering, continued refusal to approve with an old selection, mismatched selections and corrupt current pixels. The full queue regression verifies the latest/archived labels and open state. No live evidence or images are included in tests.

Deployment changes only `includes/admin.php`, `includes/image-editor.php` and `includes/c2/image-store.php`. No migrations, worker/contract changes, queue operations or selections are required.

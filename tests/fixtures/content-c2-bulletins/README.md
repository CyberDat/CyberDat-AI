# Public advisory HTML for full-freeze acceptance

Derived from the exact Drupal/Vates responses captured in the owner-approved 7 December diagnosis. The original response stays outside Git: page-level Drupal configuration triggered a credential-shaped string scan. No scanner exception is used.

Fixtures retain only the complete parser advisory container (`div.node-sa` / `article`), wrapped as inert HTML. No advisory passage is edited or redacted. `manifest.json` records original response hashes, fixture hashes and exact expected extracted-text hashes. Tests assert extracted text equals the original response's parser output. No JavaScript runs.

Set `CDCA_C2_SAVED_VENDOR_HTML` to replay the untouched original snapshots offline as well. CI uses the checked-in full advisory containers, not synthetic bulletin text. Other queue/evidence records in the test are explicitly synthetic; the MSRC title/summary is the literal public stored RSS case. No source truth or publication is asserted.

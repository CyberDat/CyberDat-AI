# VPS C2 v3.1 — Stage A implementation (12 December 2026)

Base VPS: e23f336b96f80de244df49e116638adfd78a7ab7. Contract:6398b7398e3a095f064416af6c8595d5541439b8. Branch feat/content-agent-c2-vps-v3. Source/tests only; no staging installation, queue operations, credentials, migration, Nginx, timer or Research changes.

## Delivered

Negotiated2.3/document4/c2-facts7/context2 beside unchanged2.2/document3 and2.1. The five existing routes select a validator by header; receipt namespaces and eligibility are protocol-specific. Existing snapshots/versions are not rewritten. Document4 checks every why_it_matters/related_cve leaf with normal CP bindings, attribution and style; schemas enforce section lengths. KEV/NVD-only CWE atoms are passed identically in snapshot.cwes, brief.cwes and key_facts.cwe, with unknown/vendor-only values rejected. Context2 pins the independent release ID and manifest hash; four approved records (including Exchange) pass exact fields/annotations and the existing PID. Old context1/runtime resources stay intact.

Stage A consumes an explicitly reviewed c2_plan31 in the existing operator freeze path. It validates metadata/supports but does not choose topics, classify importance automatically, fetch a new provider, or render CVE crosslinks. Those remain Stage B. Existing vendor HTTP domains, transport, robots and PID are unchanged. The source registry packaged from the contract is not connected to the HTTP allowlist.

Separate image phase follows accepted text; its ticket never extends a generation lease/attempt.3–4variants, each paired1600×900+1200×630, <=1.5MiB/file. Content signatures, CRC/container boundaries, exact dimensions, declared hash, metadata/animation/trailing-data rejection precede native decoding. A fixed PHP CLI child has128MiB and a hard5-second parent deadline, converts fresh RGB pixels and encodes metadata-free PNG/lossless WEBP; output is rechecked and separately hashed. No uploaded filename/URL is accepted. Raw uploads are discarded; private sanitized pixels and atomic fsynced manifests remain outside the webroot.

Image routes require the original HTTPS/Basic/worker headers plus explicit illustrations.upload scope. Existing keys retain five scopes on upgrade. Prepare retry rotates its hash-only ticket with unchanged expiry; occupied identical slots return200, incompatible bytes are rejected; crash after pixels before receipt can resume safely. Corruption/stale versions/partial batches cannot satisfy approval. Rate limits return429+Retry-After; quota/free-space failures507 block image operations without changing text attempts. A global nonblocking lock serializes image writes, below the contract's maximum parallelism. Limits:2GiB total,32MiB/version and max(512MiB,10%disk) free reserve. Selected/active files are never deleted to make room. No cleanup schedule or source schedule is installed; capacity fails closed. Expired incomplete temporary/terminal-unselected retention may be extended in a later maintenance task, without deleting protected images.

Editor/admin+nonce selects a ready current-version pair. The hero uses the private authenticated stream. One private WordPress attachment is reused for the selection identity, assigned as the linked draft's featured image, with fixed caption and validated alt. No public uploads copy or generated thumbnails. Anonymous/readers receive no attachment URL; private attachment/page/media guards apply. Editor selection cannot approve/publish; approval atomically checks current text hash, server PASS, selected pair and featured identity. Missing runtime also fails closed for document4. WordPress posts remain draft and image attachments private under their save filters; this plugin never invokes publication/scheduling.

The shared renderer adds Why it matters, CWE and selected hero; old document3 keeps its renderer/placeholder behavior. Sources, technical data and image scene never execute HTML; scene remains private and is omitted from review cards/Telegram.

## Tests and screenshots

Run pinned contract validator, PHP policy bridge, context31, full article31-freeze, images, image-preview and all prior CI suites. The SQL tests require the existing isolated /tmp Unix-socket guard and a disposable WordPress core checkout, never wp-load.php/staging config. Fixtures use saved bulletin HTML and official target-specific KEV records; no live vendor fetch/Ollama/image model.

The image preview test uses actual WordPress insert/meta/capability/nonce/thumbnail APIs and exports its native review renderer HTML. Browser harness serves only those synthetic artifacts on127.0.0.1. Four widths390/768/1280/1920 × article/review × Chromium/Firefox/WebKit. Pixel illustration is a deliberately synthetic local fixture, not an AI artwork or published asset. Assertions include natural image size/caption, Why/CWE, radio selection, collapsed service panels, no page overflow/JS errors/external requests. Screenshots are CI artifacts, not staging evidence. New CI job also runs the prior document3 browser suite.

Native image coding uses [PHP GD imagecreatefromstring](https://www.php.net/manual/en/function.imagecreatefromstring.php) after explicit format/container gating; output bytes are verified rather than trusting [imagewebp's return value](https://www.php.net/manual/en/function.imagewebp.php).

## Future installation requirements — NOT executed

Owner approves an installation separately. Verify installed plugin/theme baseline, backup plugin+three theme files and Content data, and verify restoration. Install changed plugin files/resources and only the3changed theme files, not a historical whole theme. No schema migration: original C2 DDL is unchanged; run dbDelta dry-run0ALTER before any future deployment.

Verify patched PHP/GD/WEBP support, proc_open and fixed /usr/bin/php with128MiB/5s codec; verify existing PID Node runtime separately. Provision /var/lib/cyberdat-staging/content-c2/illustrations mode0700 owned by the application user, outside document root, no symlinks, with sufficient disk. Never enable CDCA_C2_ISOLATED_TEST or deploy preview/test fixtures into the public site.

Explicitly grant an approved key with `wp cyberdat-content c2 imageaccess --worker=<id> --key-id=<uuid>` under the existing owner-admin WP-CLI identity; --revoke removes only image scope. No token reissue is required and none occurs on file installation. Nginx worker-only Basic Auth must separately allow exactly the3POST image paths and canonical PUT blob path, with a scoped upload body cap sufficient for1.5MiB. Preserve restrictions on other routes and all staging safety/outbound exceptions. Stage A adds no outbound exception.

Keep queue paused through installation/live checks. Worker must implement the2.3 tuple and separate image phase in its own task; old2.2 jobs remain available through2.2. Test authentication, private streaming, selected featured draft and no publication after authorized deployment. Source-only PASS is not live staging acceptance.

Rollback: pause image intake, revoke illustrations.upload, restore changed plugin/theme files from verified backup and preserve new image files/manifests for recovery. No database restore/checkpoint reset/source change. In particular do not roll back Research or other independent components. No new timer is required.

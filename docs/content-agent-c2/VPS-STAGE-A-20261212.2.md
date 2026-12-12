# Stage A addition and deployment plan, 12 December 2026

Contract release: c2-v3.1@2026-12-12.2; commit 7d68caa6a9306868de32c5e90a9bbee8c0e0a097; tree 803ecbdfcfdf406241cce6de3cd1f6a9f2d8d3c0.

## Lossless image choice

Use a 2 MiB cap both before and after fresh-pixel lossless re-encoding. This accommodates the reported 1.9 MiB rain/smoke frames without reducing detail. A pre-encoding-only cap would leave output storage unbounded; lossy q85 would introduce an avoidable second loss. All signature, MIME, actual dimensions, metadata, animation, checksum and trailing-data guards remain. The codec keeps its fixed 128 MiB memory and five-second hard deadline.

New c2-illustrations/2 is explicitly negotiated using X-CyberDat-Illustrations-Policy on every request. Missing header means unchanged c2-illustrations/1, capped at 1572864 bytes, preserving current worker compatibility. Opt-in profile2 is capped at 2097152 bytes. The selected profile is bound to the batch; cross-profile batch commands fail. Status uses the selected profile, with policy/maximum response headers. Current worker needs a separately approved profile2/pin update to use the larger allowance; no worker branch is changed here. Protocol2.2/document3 is preserved.

Prepare reserves all final sanitized pairs plus one in-flight output and bounded manifest overhead; raw inputs are never persisted. This permits four 2 MiB pairs within the unchanged 32 MiB/version quota, and retains 2 GiB global quota and free-space reserve. No deletion or quota increase.

The contract reference rejects malformed/non-numeric/out-of-range URL ports as SOURCE_URL_DENIED. No retrieval admission or PID rules change.

Related CVE is filtered only when rendering: the primary key_facts.cve is omitted; an empty filtered row is absent. The document field and RELATED_CVE_SCOPE are unchanged; no Stage B crosslinks.

## Independent worker check

Worker 0c4d8d8bb1d8e99b2d26a7256af66839e2135551, parent c503551824621537c8105e4399f5aea62508add0, CI48959689125 success. Its original pinned schemas and actual Transport/Uploader run over loopback HTTP through a disposable CLI adapter into the actual PHP API and isolated SQL/private image store. Test-only adapter supplies transport TLS facts; this is not evidence of live staging TLS, which is checked separately during authorized installation. No worker implementation edits, Ollama, image generation or staging jobs. Normal prepare/PUT/commit/status and actual server refusals/recovery for ticket rotation, expired batch and occupied slot pass.

## Installation scope

Verify installed plugin equals e23f336 and preserve the current 455-file theme except the three Stage A theme files. Backup full plugin, changed theme files, scoped Content data and touched Nginx file; verify archive restoration and SHA256. Provision the private image directory; explicitly grant only illustrations.upload to the existing approved worker key. Narrowly extend the worker-only Nginx route gate for the three POST image paths and canonical PUT blob path, with a 2 MiB body cap. nginx -t, reload and wait for accepted workers before evaluating. Keep existing Basic Auth, outbound safety and all eight timers.

C2 DDL is unchanged: dry-run must show zero ALTER. Install plugin through a verified temporary tree and atomic exchange, replace only three theme files, verify every installed byte. Queue remains paused, no new jobs, no claim or generation. Test live authenticated status2.3 and2.2, site/Map/timers and editor empty-image screenshots. No publication or Stage B.

Rollback restores plugin/three theme/Nginx files and the previous image scope if a site regression occurs, retaining new private images. No full database restore, source/checkpoint/timer change. One-install sudo approval is required by the owner and expires after this deployment.

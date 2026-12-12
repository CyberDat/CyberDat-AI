# C2 v3.1 contract release c2-v3.1@2026-12-12.2

Owner task12December2026: 2MiB images and malformed URL-port refusal. Parent6398b739. Wire protocol2.3, document4, c2-facts/7, c2-caps/2 and the independent context release/hashes are unchanged. related_cve and RELATED_CVE_SCOPE are unchanged.

## Negotiated image profile c2-illustrations/2

The new profile raises BOTH original-file and sanitized-output cap to2,097,152bytes (2MiB), preserving fresh RGB lossless PNG/WEBP encoding. No lossy quality85 step is introduced; checking only before encoding is rejected because encoded output can grow. This accommodates the reported1.9MiB rain/smoke frame without a second quality/smoothing pass. Format/MIME/signature/CRC/dimensions, metadata rejection/removal, memory128MiB, hard5s decode, private storage and all other controls stay unchanged.

Protocol2.3 requests select their image profile using `X-CyberDat-Illustrations-Policy`. Missing header defaults to c2-illustrations/1. Only values c2-illustrations/1 or c2-illustrations/2 are accepted. Claim/status capabilities.illustrations_policies MUST contain exactly the selected singleton; prepare.policy MUST match it. Response status.illustrations_policy and X-CyberDat-Illustrations-Policy echo the selected profile, with X-CyberDat-Image-Max-Bytes giving1572864or2097152. Every image prepare/PUT/commit/status uses the same profile/header. A batch records its profile and cannot be reopened through the other profile. Unknown/mismatched profiles return426 UNSUPPORTED_PROTOCOL before issuing a lease or writing pixels.

The existing profile c2-illustrations/1 remains1.5MiB for input and sanitized output and stays the default. Thus the already released worker continues2.3 without a schema/status surprise. A future worker uses profile2 only after checking the matching response header/status tuple; it must not send2MiB images to an unadvertised profile. No worker code is changed by this release. Old2.2 requests remain unchanged and do not acquire image privileges.

Prepare admission reserves worst-case final paired pixels plus one in-flight sanitized pixel file and manifest allowance: (2×variant_count+1)×profile_file_limit+32768. Original files are streamed/in-memory, not accumulated on disk. Existing32MiB/version,2GiBglobal and free-space reserve remain hard caps. Four variants at2MiB need<=18MiB+32KiB for a new empty version, rather than incorrectly reserving all originals+outputs together and rejecting four variants. Replacement batches may still be refused at protected-storage capacity; no selected/active image is deleted.

## Reference URL refusal

urlsplit and .port access are guarded. Nonnumeric/out-of-range ports and malformed bracket authorities return SOURCE_URL_DENIED, without ValueError escaping. HTTPS/exact-host/path/SSRF rules do not change. Vectors cover approved/foreign hosts with :x, overflow65536, malformed IPv6, old/new image boundaries and a1.9MiB declaration. Binary runtime tests additionally exercise actual noisy lossless pixels and pre/post-encode enforcement.

# C2 v3.1 contract validation — 12 December 2026

Scope: repository contract, schemas, fixtures and offline reference only. Staging exception: native queue control set to paused at 2026-12-12T05:14:01Z; claim-eligible []; protected job/version/event/snapshot/attempt/receipt/preview rows for #11–#13 compared before/after unchanged. No plugin/worker code, database schema, Nginx, service, timer, Research, Map, theme, production or main change. One-shot queue permission closed after that operation.

## Results before publication

| Check | Result |
|---|---|
| New Draft2020-12 schemas | 24 new;52 total including historical schemas |
| New schema vectors | 61/61, positive and negative |
| New policy/reference vectors | 139/139 |
| New protocol text cycles | 16/16 messages (article and card); digest and byte-budget checks PASS |
| Separate illustration cycle | 3 variants,6 actual files, paired receipts, selected draft/document hash, approved_unpublished |
| New review assertions including integrity/spans/cycles | 305/305 |
| Prior v3 review assertions | 451/451 |
| Prior lexical decisions | 290/290 unchanged |
| Approved context/1 reference | bf540272 accepted; synthetic release rejected |
| Context/2 release, old3 texts + Exchange, byte/JCS hashes and CP annotations | PASS |

Run: `python tests/content-c2-contract-v31/validate.py`. It invokes the historic validator as well, so451 is a nested separate regression count, not305+451 unique vectors. The old validator includes its290 lexical vectors as an aggregate regression; do not inflate totals by adding all displayed counts. CLI exits nonzero on any failure. Network is not used by tests.

Review dependency: Pillow13.0.0, used only for synthetic PNG/WebP fixture decoding/re-encoding; pinned in requirements alongside prior pinned schema dependencies. The local review used the official cp313 manylinux wheel with SHA256 `5f56499c1a74d2b862beb0c33b8016f99d095858455df9d21583bbbc1c15b582`, extracted to the isolated report workspace, not installed on staging/system Python. Future deployed decoder dependency is separately reviewed at implementation; this is not approval to add Pillow to the PHP plugin.

New cases cover every admission class, one source/reprint/same report/same corporate parent, missing why/check/action/depth, CVSS boundary/product matching, borderline review, each registered publisher and forbidden URL shapes, authority roles, new text-leaf facts/attribution/style, vendor-only CWE rejection, approved/tampered Exchange release, PNG/WebP content signatures, actual metadata/truncation/trailing bytes/dimensions/hash, worker/nonce/stale/incomplete image approval, expiry/revocation/version mismatch,3/4 versus2/5 image variants, alt/caption/style and wire version mismatches. Contract review does not substitute for future real HTTP/auth/concurrency/resource/quota/renderer/cleanup integration acceptance.

## Historical fixture correction

| Files | Before | After | Expected decisions |
|---|---|---|---|
| v2.2/example.brief.json, example.explained.json | synthetic context git_commit | approved bf540272 context/1 | unchanged |
| v2.2/example.brief-cycle.json, example.explained-cycle.json | same synthetic marker and dependent hashes | approved provenance plus recomputed evidence/input/result hashes | unchanged |
| tests/content-c2-contract-v3/policy_reference.py | only synthetic release accepted | only approved bf540272 for historic context/1 | all106 document/role decisions retained |

No runtime historical snapshot is rewritten. No lexical vector expected decision changed. Source text and CP spans are preserved in corrected historic fixtures.

## Publication gates

Before moving the remote branch: gitleaks working files and local commit diff must have zero findings; GitHub API-created full tree must equal locally computed full tree; all untouched base blobs/paths must remain identical. Move only feat/content-agent-c2-contract with expected old bf540272 and force=false. After publication check head/tree and the GitHub Actions contract job. If CI has not completed, report that explicitly rather than declaring remote CI PASS.

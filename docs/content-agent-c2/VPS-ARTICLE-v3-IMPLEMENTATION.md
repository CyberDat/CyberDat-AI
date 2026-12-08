# VPS article v3 implementation — branch only

Base: `78a5f08e8960719100d881dee9ae4fca8e698b42`. Contract merged as a parent: `bf540272c1c20e094d8923f37c9ec7536e9f833b`. Branch: `feat/content-agent-c2-vps-v3`. Implementation and isolated tests only; no installation, queue operation, real generation or staging access.

## Existing queue and immutable versions

The existing five POST v2 routes, Basic Auth boundary, hashed credentials/revocation, SQL queue/version/audit/control tables, leases180s/heartbeat45s/deadline900s/three attempts, pause/drain and rate limits remain authoritative. No new queue or table/column/migration is introduced. Request header/body/capabilities select exactly2.1/facts5 or2.2/facts6/context1/document3. Status advertises the selected tuple; old2.1 responses are unchanged. SQL eligibility selects only matching frozen inputs; an invalid JSON row cannot break all claims. Active-job exclusion remains global per worker across protocol versions. New2.2 receipts have a versioned key namespace; old stored receipt keys retain their original meaning. A legacy request cannot operate on a2.2 lease.

`CDCA_C2_Schema::article()` loads15 exact packaged schemas from resources/c2/v3 with network resolution disabled. The original13schema package remains intact. Every result is checked independently of local_checks. Accepted versions store document3, cover text, provenance and server policy6 checks.422 records only a closed code; it never stores the rejected text. Prompts/raw model responses remain unaccepted. Model, token, byte/time limits and provenance checks are unchanged.

## Context and pre-freeze support

`article-context.php` pins the approved contract release and registry SHA, verifies raw/canonical/annotation hashes, exact product aliases and complete record field maps, and runs unchanged pinned PID before adding context. Three records and40 reviewed spans are copied byte-for-byte; no global glossary/caps expansion. Context metadata never enters the ledger. Ordinary facts receive exact source/fragment/code-point locations. Context authority is enforced per location, field and claim even when a canonical name is also present in a vendor source.

The existing operator-reviewed scope plan is still required. Protocol2.2 additionally requires an operator-reviewed `article-support.schema.json` plan. This is input support, not a worker upload, model permission or semantic oracle. Support units must refer to the selected target fragments and proper source roles; version-table cells must be literal vendor values. Units cannot add numeric facts absent from their own cited fragments. IDs are unique. Explicit vendor customer actions and source-bound omissions are reviewed before freeze. Cover-hint permissions are source-bound. Metadata cannot create new ledger facts. Context supplies generic descriptions/check procedures only.

Future operator invocation (not performed):

```text
wp cyberdat-content c2 freeze --job=<id> --protocol=2.2 \
  --scope=<reviewed-scope.json> --annotations=<reviewed-source-spans.json> \
  --article-plan=<reviewed-article-support.json> \
  [--bulletin-artifact=<existing-server-sealed-artifact.json>]
```

The existing command still defaults to2.1; no old snapshot is rewritten. Only news is enabled for2.2. The old source projection and sufficiency gate run first, then context/support are appended and independently validated; final format can be brief if the received evidence/support cannot satisfy explained. Never fabricate three attack steps or a fixed version to fill the layout. Missing/invalid support blocks freeze before writes. The full actual job envelope must pass schema and240000-byte checks; complete remains65000bytes and document60000bytes.

Support unit labels are reviewed inert/PID-checked input instructions, not article prose and not new facts. The old name-marker scanner still applies to every rendered leaf and actual brief guidance. In particular adjacent known aliases joined by “and” can trigger the approved anti-concatenation rule; use descriptive words/commas in prose. No policy exception was introduced for this limitation.

## Renderer and review UI

`includes/article-render.php` is the single renderer for the queue, WordPress draft content and theme page. All model/source segments are escaped. Only known numeric markers produce local source-anchor links; source metadata supplies safe HTTPS URLs, context supplies a labelled local reference. Structural elements/labels are controlled code. No model HTML, Markdown interpretation, images, remote fonts, script or image generation. Hero space is reserved. Cover is a collapsed text block. Checklist boxes are unchecked; no fake reviewed/editor attribution.

Reviewable v3 versions render first, with service/evidence/quality/provenance JSON collapsed below. The displayed scope/enrichment is derived from the hashed frozen input, not a stale pre-freeze request. Legacy documents keep their old reader and preview behavior. Human decision retains its empty required choice and server rejection of an empty transition. Preview remains editor+nonce guarded, idempotent and draft-only; reject/delete still trashes the linked WordPress draft. Worker scopes do not include preview/approve/publish.

### Theme baseline safety

The requested VPS base contains a historical theme, not the complete installed staging theme. **Never install its entire theme directory.** The article module is exactly three new theme files:

- `inc/article-v3.php`
- `single-c2-article.php`
- `assets/css/article-v3.css`

The plugin loads the integration module at after_setup_theme only when that file exists. It chooses the dedicated template only for an authorized, intact marked document3 draft. The existing functions.php, index.php, ordinary single-content template, header/logo, Tools, Research/Map and all other theme files are unchanged. On the real theme the existing header uses its CyberDat3B logo. A later installation must verify these three paths against the actual accepted theme and copy only this module with the plugin delta. No permission to overwrite the historical theme is implied.

## Tests and reproduction

- `python tests/content-c2-contract-v3/validate.py`: immutable contract review,107new schema/106policy vectors,79old schema cases,290old lexical vectors and16cycle messages.
- `python tests/content-c2-article-v3.test.py`: independent PHP decisions/codes on213new vectors. Synthetic example release IDs are mapped to the actual approved package; vector expectations are unchanged.
- Native parser test: saved untouched advisory containers→existing extraction/PID/scope→context/ledger→actual full freeze→claim→complete→saved synthetic test draft→shared render, on Drupal/Vates/MSRC RSS. No HTTP or model. Conservative reviewed plans select brief; explained freeze/complete/preview is separately tested with the full synthetic vendor-table/attack-step fixture. This is not a real-model quality benchmark or evidence that every bulletin supplies three explained steps.
- Store/API: tuple negotiation, version segregation, claim replay, heartbeat, drain, complete replay,422non-persistence, DB rollback/retry, secrets, revocation and worker-no-publish/approve, plus unchanged old SQL/concurrency/retry suites.
- Real isolated WordPress APIs: legacy and v3 editor/nonce/read rights, escaping including HTML/shortcode/Markdown payloads, duplicate prevention, draft/publish fence, correct template routing, rejection/trash and existing decision tests.
- `preview/article-v3.php` renders only the immutable synthetic explained example. `tests/article-v3-browser.test.cjs` checks Chromium/Firefox/WebKit at1440/390/320pixels, marker anchors, red/green version cells, loaded3Blogo, empty hero, collapsed cover, no overflow/JS errors/external page requests. CI uploads six desktop/mobile PNGs and JSON. Firefox page instrumentation is not a claim of complete browser-process network visibility.
- CSS is scoped, has no animations or remote font/image request; empty hero reserves geometry. Production CWV (LCP/INP/CLS) remains unmeasured because no deployment/live load test is authorized.

Pinned npm lock is review-only Playwright1.56.1; existing composer.lock/runtime dependencies and PID engine are unchanged. CI runs all old/new PHP suites, independent references, lint, browser screenshots and gitleaks. Local WebKit requires the existing private Mesa/DRI libraries and launcher preserving LD_LIBRARY_PATH; no system package or staging change was made.

## Future rollout and rollback — separate owner task required

1. Independent worker implementation/parity review and measured generation-budget fit; no worker change is included here.
2. Verify actual installed plugin/theme SHA, paused queue, current config/model digests; preserve Research/Map timers. Backup plugin, C2 data and the three theme paths; restore-check backups.
3. Install reviewed plugin delta and only the three new theme files atomically according to the later authorized plan. No DDL is needed; verify dbDelta dry-run0ALTER. No credential, Nginx or source-domain change is required by this code.
4. Verify paused status for both protocol tuples, native tests, private previews and unchanged site/routes/timers. Do not migrate old snapshots or claim any job automatically.
5. A separately approved pilot selects/reviews scope and article-support for each new job, freezes2.2, measures actual model output/finish reason under unchanged budgets and obtains human review. Rendering is not factual-truth or editorial-quality certification.
6. Roll back file delta/module to verified backups; preserve immutable old snapshots/versions/receipts and existing pause. No complete WordPress database restore or publication is authorized.

# C2 v3 lease recovery and review spacing

Base: `62b82a147057374dd9debdb634eef1a24c748fcb`. No protocol, schema, source-freshness policy or generation change.

## Lease findings

The contract requires recovery before the next new claim, not on status or through a new timer. The first claim that reaps an expired first attempt may return no job: recovery keeps attempts=1 and schedules the existing 120-second delay. A fresh claim ID after that delay can request attempt2. The second retry delay is240seconds; the third expiry leaves queued+needs_human_review and prevents a fourth attempt. The lease implementation is unchanged.

The native SQL/API regression now covers requeue/fencing, closure of the previous attempt, preservation of frozen evidence, exact backoff boundaries, attempts2/3, third-attempt exhaustion, transactional rollback/retry and an operator's new frozen revision without resetting attempts or overwriting the old snapshot. Simulated time is injected only into the isolated test clock.

In the observed pilot, #13 was reaped at2026-12-12T04:32:55Z and its first retry became due at04:34:55Z. The same-time null-claim receipt is consistent with that backoff. The frozen source hash subsequently differed from Research despite unchanged source content hashes: automatic aging priority and receipt timestamps changed. Do not bypass INPUT_CHANGED or edit immutable snapshots. A separately authorized queue operation must compare exact semantic evidence, keep editorial approval, create a new audited frozen revision if warranted, and preserve the already-used attempt. This change does not install an automatic metadata-refresh policy.

## Review UI

The desktop article rule deliberately removes outer horizontal padding for the public page. The admin review reuses the article inside its own dark container, so it now gets an explicit18–28px inline gutter regardless of that desktop rule. Other admin controls and legacy document rendering stay unchanged.

The empty hero carries an explicit `is-placeholder` state. That state displays a compact56px-minimum notice, “Image will be added”. Full hero geometry remains defined for a future non-placeholder illustration. No image, logo, remote request or model output is added.

Native preview tests retain escaping, rights, nonce, draft-only, idempotency and legacy assertions. Browser assertions cover the placeholder height/text and the admin heading gutter at desktop and mobile widths. Source content and fact-check decisions are unaffected.

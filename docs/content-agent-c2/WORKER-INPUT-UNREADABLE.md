# Worker input compatibility — c2-worker-input-20261223.1

Additive extension of protocol 2.5. No change to facts, documents, source checks,
existing failure codes, older protocols or model-generation accounting.

## Wire contract

`POST /claim`: an upgraded worker supplies optional top-level `worker_version`
(a stable release/build identifier, 7–64 ASCII letters/digits/`.`/`_`/`+`/`-`,
starting with a letter/digit). Use the actual build, preferably a full commit SHA;
do not randomize the version or rotate it per request. Include it in claim
idempotency: a changed version needs a new claim_id. Old clients may omit it.

After a successful claim, if input schema/registry/decoder compatibility fails
BEFORE any model work, report `POST /fail` with the original authenticated lease
identity and a stable failure_id:

```json
{"code":"WORKER_INPUT_UNREADABLE","stage":"claim","retryable":false,"worker_version":"9097d5d"}
```

This is the `failure` object, not the complete request envelope. The version
must match the value recorded by the server at claim; it cannot change on fail.
The lease token, worker_id/key permissions, input_sha256, live lease and
idempotency requirements remain mandatory. Malformed input does not justify
inventing identity: if the outer lease envelope cannot safely be read, stop and
report a transport/operator error instead. Do not send evidence, exception text,
paths or secrets in failure metadata. Quality/model failures must continue using
their existing codes. In particular LOCAL_SCHEMA_FAILED retains its old behavior.

A successful fail acknowledgement has HTTP 200, state `queued`,
`attempts_used` equal to the pre-claim budget (possibly zero), disposition
`worker_incompatible`, and `next_attempt_at: null`. This is a worker-reported
failure code, not a new HTTP error emitted by claim. Null here means no timed
retry for that worker/version/input; the worker should poll normally with a
new claim_id for other eligible jobs. On HOLD disposition is `hold` instead.
Retries of the identical fail receipt return `idempotent: true` and never refund
again. Changed payload under the same failure_id remains an idempotency conflict.

## Server state and loop protection

- Claim temporarily reserves the usual attempt. Accepted WORKER_INPUT_UNREADABLE
  refunds exactly that attempt and closes its historical lease with this outcome.
  Existing spent attempts, draft versions and frozen snapshots are preserved.
- Persistent exclusion key: `(job_id, authenticated worker_id, worker_version,
  input_sha256)`. Same worker/build/input cannot claim it again. Token/key rotation
  does not bypass this key. An omitted version also cannot bypass that worker's
  existing exclusion. A different worker or actual build, or a normally rebuilt
  changed input, can retry, subject to all ordinary eligibility/integrity checks.
- Policy `v2.5/worker-input-policy.json`: N=3 accepted rejections per job in a
  rolling 86400-second window, across workers/builds/input revisions. On the Nth,
  block the job with `WORKER_INPUT_UNREADABLE_HOLD`, retain state `queued` for
  legacy admin compatibility, and show HOLD requiring owner review. No worker,
  new version or elapsed day automatically clears HOLD. Incompatible exclusions
  remain durable; an ordinary deployment never resets them.
- Idempotent retransmissions do not count as additional rejections. Row locking
  and one transaction cover refund, lease close, block, history and receipts.
  Permanent internal input_reject receipts record worker/build/input, lease,
  timestamp and before/after status, attempt budget and revision. No DDL needed.
- After commit, the existing VPS alert spool receives
  `WORKER_INPUT_UNREADABLE_HOLD` with job ID and build. Existing Telegram delivery,
  deduplication and credential handling apply. A malformed/unauthorized request
  cannot refund an attempt, create an exclusion or trigger a HOLD alert.

## Required worker change (separate Claude Code task)

Send the actual build on claim. Catch input decoding/schema/registry mismatch
before generation and submit this new failure with the same build and lease.
Recognize `worker_incompatible`/`hold`, attempts_used=0 and new claim-stage enum.
Retain safe spool until the acknowledgement; retry idempotently after transport
failure. Do not map model output/schema/fact-check failures to this code. Update
its pinned contract schemas and add worker tests; server changes alone do not
alter old worker behavior. No Python worker code is changed by this release.

Normative request vectors: [examples.worker-input.json](../../schemas/content-agent-c2/v2.5/examples.worker-input.json).

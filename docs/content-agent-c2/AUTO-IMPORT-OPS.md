# Auto-import operations extension — c2-auto-alerts/1

Owner authorization 2026-12-19. Compatible server-only extension: wire 2.4, document/5, c2-facts/12 remain unchanged for this operations release. Identity/grouping is a separate subsequent release.

## Operator recovery

An authenticated staging administrator may reset the **effective enrichment attempt counter** for one Research ID after correcting infrastructure. A reason of 10–500 characters is mandatory. The reset appends ENRICHMENT_RETRY_RESET with the exact current evidence hash, previous effective count, actor, reason, timestamp and `http_budget_reset=false`. Old ENRICHMENT_STARTED records are never deleted or edited. Subsequent attempt accounting begins after this marker. The six-request network budget remains cumulative for the same source hash. Job attempts, drafts, editor decisions, snapshots, queue mode and publication settings are unaffected. A worker cannot perform this action. Owner-approved recovery in this task is limited to Research #68390 and #68391.

PID infrastructure failures must be distinguished from hostile source content. A failed runtime preflight creates a system_error audit entry, not a content rejection and not an enrichment attempt. The PID finding rule itself is unchanged: a finding or truncation fails closed. Legacy retrieval callers retain their public content-error shape; the automatic importer retains a typed internal infrastructure reason.

## Incident envelope and delivery

`schemas/content-agent-c2/identity/alerts.json` is normative. Messages carry a machine code, fixed short explanation, actual Research/job context when available, event time and the **real deployed VPS commit**. No invented Research/job 0 and no zero SHA. A global preselection error explicitly says that no item/job has been selected. No stderr, prompts, draft/source text, credential, URL or arbitrary exception message is included.

The deployed commit is read from root-owned, non-writable deployment metadata, created and checked by installation. A per-invocation bounded context file can recover the last Research/job IDs after a process timeout; a random invocation ID prevents attribution to a previous run. A service timeout, invalid JSON, oversized output and non-zero process exit have distinct fixed codes. Raw PHP stderr is discarded, never forwarded.

The sender groups the same root-cause code across Research IDs into one incident. At most one failure **send attempt** per six elapsed hours; the reservation is persisted before sendMessage, so an uncertain remote outcome does not produce rapid duplicates. This trades an immediate retry after an uncertain network failure for the requested anti-spam bound; the next attempt is eligible after six hours. A healthy completed cycle produces one recovery for a previously delivered incident. An OFF/skipped cycle does not prove recovery. A healthy summary does not recover an outstanding tick failure. All previously failing actions must recover first.

Quiet hours are 23:00 inclusive to 07:00 exclusive, Europe/Berlin, matching the PC watchdog at worker b9995fa. Auto-import failures and recoveries wait through quiet hours. Existing unrelated emergency/wake notifications are not changed. A failure that starts and resolves entirely during quiet hours without delivery closes silently. Telegram offers no exactly-once primitive; local reservation and durable state bound retries, and recovery delivery is best effort.

Only sendMessage is used. Credentials remain exclusively in the existing `/etc/cyberdat/c2-telegram.env`, owned by the notifier UID, mode 0600. A separate import-operations spool and state are used; the legacy/wake sender is not replaced. Installation may initialize the owner-reported legacy AUTO_IMPORT_FAILURE incident (19 December, 20:45 UTC), without inventing its cause, so a subsequent healthy cycle can send the requested recovery. Quiet hours still apply.

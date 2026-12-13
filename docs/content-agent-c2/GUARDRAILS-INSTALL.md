# Guardrails installation — staging only

Base is the actually installed03313279, not historical4eb1e959. Glass is already installed. Verify exact plugin SHA256 and preserve active pilot leases/history. Back up the plugin, Content tables, staging Nginx file and any preexisting C2 monitor files; verify restoration/gzip. Install a checked candidate plugin atomically; do not replace the theme or restore the full DB. The production plugin schema does not change: dbDelta dry-run must plan0ALTER.

Add only validate to the existing worker Nginx route gate, nginx -t, reload and wait for the accepted configuration. Keep existing Basic Auth/worker identity. No staging-safety/Research/map/theme changes.

Copy the existing, version-verified WP-CLI phar to root-owned /usr/local/libexec/cyberdat-c2/wp-cli.phar so the service does not traverse the owner's private home. Copy pinned ops scripts and new systemd units. Create private alerts/canary directories. Create cyberdat-c2-monitor with no login and only the staging supplementary group required to read the bounded spool; create the empty0600 secret template with that account as owner. Existing secrets or a filled file must not be overwritten. Notifier accepts only the fixed credential path.

Start one controlled synthetic canary. Check success, its separate table prefix, empty fixture tables, the real queue/leases unchanged and no WordPress post created. Start the new daily canary timer and60second alert timer. Check the original8 timers' hashes and activity independently. Empty Telegram config must produce not_configured without network or startup failure. Test2.2/2.3 status, validate's auth and shared limiter, site/map read-only, file SHA256 and zero ALTER.

Do not rebuild/reset14 again: it was already repaired and reset under the preceding owner authorization. Preserve14–17 and current queue mode. system_error recovery is automatic only for a healthy changed validator build; it never modifies an accepted draft or editor decision.

Rollback this installation if another component breaks: pause only if needed to avoid new leases, disable only these two new timers, atomically restore the original plugin and staging Nginx backup, test/reload Nginx. Preserve C2 history; no full DB restore. A filled Telegram secret is never printed or copied into general evidence. Close one-use sudo scope at end.

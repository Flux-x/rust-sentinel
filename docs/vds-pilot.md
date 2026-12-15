# VDS pilot

Gate: Debian WSL build, unit tests and the real-process end-to-end harness must pass first. The pilot uses only a new `rust-sentinel` user, `/opt/rust-sentinel`, `/var/lib/rust-sentinel`, and two new systemd units. The panel binds to `127.0.0.1:8787`; no firewall or existing service changes.

Before install: confirm pinned SSH identity, Debian x86_64, free panel port, absent unit names and paths, and host memory/disk. Stage exact release binaries and unit files, verify SHA-256, then install. Enable the collector and agent units separately. Record `systemctl status`, `ss -ltn`, `/health`, sanitized event/alert counts, memory and CPU. Inject only synthetic events through the private Unix socket for rule smoke tests. Do not run authentication attempts or network scans.

Rollback: `systemctl disable --now rust-sentinel-agent rust-sentinel-collector`; remove these two unit files and `/opt/rust-sentinel` binaries, `systemctl daemon-reload`. Preserve `/var/lib/rust-sentinel` as the pilot data backup until reviewed, then remove it only on an explicit cleanup decision. No prior unit or binary is overwritten in the initial pilot.

The agent reads a file-based SSH log when configured; this VDS currently has journal-based SSH events. The pilot therefore validates authentication rules with sanitized synthetic events, while live SSH event ingestion remains pending journal support. The local panel is visible to other users on the same host through loopback; use an SSH tunnel to view it remotely and keep host logins restricted.

## Recorded pilot: 2026-12-15 23:41 UTC

- Target identity: existing pinned SSH key and strict trusted host key; Debian 13 x86_64. New pilot paths and port 8787 were absent before install.
- Release SHA-256 on WSL and VDS matched: agent `485052a81b58692095db80ebe4bf7d21ecc6b6c5f3b7fcf360fade19bf0e227d`; collector `d44ea876a66c9def13ecf17bf612162d41efaaa4abb45ed388ecee8cbc70f85f`.
- Both new units `active`, `NRestarts=0`; no existing unit restarted. State directory 0700, socket and SQLite DB 0600; listener bound only to `127.0.0.1:8787` and `/health` returned `{"ok":true}`.
- Read-only event aggregates: 240 `process_seen`, 3 `listener_seen`, 16 `connection_seen` at the recorded snapshot. Local synthetic check sent six sanitized `ssh_auth_failure` summaries from a loopback test address, yielding one `ssh_failures` alert and no real authentication attempt.
- After roughly three minutes: agent `MemoryCurrent=1,261,568` bytes and cumulative `CPUUsageNSec=226,472,000`; collector `MemoryCurrent=4,358,144` bytes and `CPUUsageNSec=150,677,000`. Host memory used was 2,167 MiB before and 2,168 MiB after; load is noisy and does not isolate Sentinel cost.
- The VDS uses journald for SSH, so live SSH authentication ingestion is **not active** in this pilot. No file watch was selected on VDS; file integrity was validated in WSL only. The optional local mock webhook is off on VDS. No public GitHub publication or remote telemetry destination is configured.

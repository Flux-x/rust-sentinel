# VDS pilot

Gate: Debian WSL build, unit tests and the real-process end-to-end harness must pass first. The pilot uses only a new `rust-sentinel` user, `/opt/rust-sentinel`, `/var/lib/rust-sentinel`, and two new systemd units. The panel binds to `127.0.0.1:8787`; no firewall or existing service changes.

Before install: confirm pinned SSH identity, Debian x86_64, free panel port, absent unit names and paths, and host memory/disk. Stage exact release binaries and unit files, verify SHA-256, then install. Enable the collector and agent units separately. Record `systemctl status`, `ss -ltn`, `/health`, sanitized event/alert counts, memory and CPU. Inject only synthetic events through the private Unix socket for rule smoke tests. Do not run authentication attempts or network scans.

Rollback: `systemctl disable --now rust-sentinel-agent rust-sentinel-collector`; remove these two unit files and `/opt/rust-sentinel` binaries, `systemctl daemon-reload`. Preserve `/var/lib/rust-sentinel` as the pilot data backup until reviewed, then remove it only on an explicit cleanup decision. No prior unit or binary is overwritten in the initial pilot.

For rollback of the later update only, copy `sentinel-agent`, `sentinel-collector`, `rust-sentinel-agent.service` and `rust-sentinel-collector.service` from `/opt/rust-sentinel/rollback-20261216` to their corresponding live paths, run `systemctl daemon-reload`, then restart only the two Sentinel units. The previous version has no `sentinel-export`; remove that uninvoked binary if reverting.

The VDS uses journald for SSH. The updated agent explicitly enables `--auth-journal` and its unit alone receives the `systemd-journal` supplementary group. No real authentication failure was generated for verification. The local panel is visible to other users on the same host through loopback; use an SSH tunnel to view it remotely and keep host logins restricted.

## Recorded pilot: 2026-12-15 23:41 UTC

- Target identity: existing pinned SSH key and strict trusted host key; Debian 13 x86_64. New pilot paths and port 8787 were absent before install.
- Release SHA-256 on WSL and VDS matched: agent `485052a81b58692095db80ebe4bf7d21ecc6b6c5f3b7fcf360fade19bf0e227d`; collector `d44ea876a66c9def13ecf17bf612162d41efaaa4abb45ed388ecee8cbc70f85f`.
- Both new units `active`, `NRestarts=0`; no existing unit restarted. State directory 0700, socket and SQLite DB 0600; listener bound only to `127.0.0.1:8787` and `/health` returned `{"ok":true}`.
- Read-only event aggregates: 240 `process_seen`, 3 `listener_seen`, 16 `connection_seen` at the recorded snapshot. Local synthetic check sent six sanitized `ssh_auth_failure` summaries from a loopback test address, yielding one `ssh_failures` alert and no real authentication attempt.
- After roughly three minutes: agent `MemoryCurrent=1,261,568` bytes and cumulative `CPUUsageNSec=226,472,000`; collector `MemoryCurrent=4,358,144` bytes and `CPUUsageNSec=150,677,000`. Host memory used was 2,167 MiB before and 2,168 MiB after; load is noisy and does not isolate Sentinel cost.
- At this initial snapshot, the VDS had journald-only SSH; the original agent did not ingest it. No file watch was selected on VDS; file integrity was validated in WSL only. The optional local mock webhook is off on VDS. No public GitHub publication or remote telemetry destination is configured.

## Updated pilot: 2026-12-15 23:50 UTC

- WSL release build, 9 unit tests and 19/19 end-to-end checks passed before updating VDS. The real journald adapter was exercised with a synthetic WSL journal entry; JSONL/Syslog export is separate and off by default.
- Previous two live binaries and both unit files were backed up under `/opt/rust-sentinel/rollback-20261216` (root-only 0700). Only the two Sentinel units were restarted for the update.
- Updated WSL/VDS SHA-256 matched: agent `a8bfdb57931a534842d2851117eed85994a38f322723d44afc0625b8ba75474d`; collector `c247b9382cce55b5c35ea379f6befcd6397d96affd528b6a4ccf2d543e52bd31`; exporter `c77c94bf206b46513eaa21e844fff3f9c63c1bf1bd4955863e280efb6f78116c`.
- Agent and collector were `active`, `NRestarts=0`, memory 1,159,168 and 1,892,352 bytes, respectively; `/health` returned `{"ok":true}` and port 8787 remained loopback-only. `systemd-journal` group access was checked as the unprivileged user. The exporter is installed as an uninvoked binary with no systemd unit or output file.
- Existing SSH journal records are readable, but no real failure arrived after the adapter started. Live failure ingestion on VDS is therefore **not yet directly observed**. No authentication attempt was made.
- At 23:52 UTC, both units remained `active`, `NRestarts=0`, with zero recent error-priority journal entries. Agent memory was 1,273,856 bytes and cumulative CPU time 421,800,000 ns; collector memory was 1,945,600 bytes and cumulative CPU time 136,284,000 ns. The panel still answered `/health`; no export output file existed in the state directory.
- At 23:58 UTC, both units were still `active`, `NRestarts=0`, and `/health` passed; zero error-priority entries in the preceding ten minutes. Agent memory was 1,265,664 bytes and cumulative CPU 2,724,142,000 ns; collector memory was 2,498,560 bytes and cumulative CPU 489,421,000 ns. The agent CPU delta from 23:52 to 23:58 is about 0.6% of one core; this short pilot does not establish a long-term load bound.

## Summary API update: 2026-12-16 00:04 UTC

- Antigravity supplied a grouped-count implementation snippet and test assertions. Codex adapted them to the collector's HTTP dispatcher and test harness. WSL release build, 9 unit tests and 20/20 end-to-end checks passed before VDS update.
- The prior collector (`c247b9382cce55b5c35ea379f6befcd6397d96affd528b6a4ccf2d543e52bd31`) was saved as `/opt/rust-sentinel/rollback-20261216/sentinel-collector-v2`. The collector restart also restarted the agent because its then-current unit used `Requires=`. New collector SHA-256 was `e0d94b0bac91fc13dc66dcb51c9e8fd932730f6b8725d81a23852f326d9a6673`.
- An immediate health request raced the service startup and briefly failed. A follow-up check showed both units `active`, `NRestarts=0`, `/health` OK, `/api/summary` returning `events` and `alerts` count groups, with collector memory 2,146,304 bytes. No existing service or firewall rule changed.

## Dependency recovery check: 2026-12-16 00:08 UTC

- Changed the agent unit from `Requires=` to `Wants=` for the collector, keeping `After=`. Its previous unit is backed up as `/opt/rust-sentinel/rollback-20261216/rust-sentinel-agent-v2.service`.
- Restarted the agent once to load the unit, then restarted the collector. The agent PID stayed `1445299` across the collector restart. Both units remained `active`, `/health` returned OK, and `/api/summary` returned `events` and `alerts`. This verifies the live agent survives a collector restart and reconnects without changing existing services.

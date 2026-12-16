# Evidence-based hardening, 2026-12-16

## Findings and changes

- Agent previously treated successful socket writes as delivery. It now requires a positive JSON response after the collector commits its transaction, with 2-second IO timeouts and a 256-byte response limit. Negative, malformed, missing and oversized acknowledgements fail. Journal subprocess execution is bounded to 3 seconds and 1 MiB output.
- Collector had no retention. Defaults now retain 100,000 events and 10,000 alerts, with pruning every 128 insertions (up to 127 extra rows), bounded listener history, durable suppression, migration of existing listener history and atomic event/alert transactions. `journal_size_limit=4194304` limits retained WAL after checkpoint; it is not a strict disk quota or an immediate file shrink.
- Every new connection previously generated an alert. Connections remain observed; destination warnings now require explicit repeatable `--allowed-remote IP` configuration. No allowlist was guessed on VDS. Historical `new_connection` alerts remain as historical data.
- Normalizing remote connections exposed a real loopback collision: connection and listener entries shared a map key. Distinct connection keys fix it; a real listener/client regression test protects it.
- Live agent explicitly watches only Sentinel's two binaries, its two systemd units and a private service-owned canary. Tests modify and restore only the canary.

## WSL evidence

Debian WSL: format check, release build and 16 unit tests passed (agent 9, collector 6, exporter 1). Release process E2E passed 22 checks. This includes real temporary processes, loopback listener/connection, file/auth inputs, schema/oversize recovery, SSH threshold/suppression, restart/outage recovery, SQLite persistence, summary/panel, local mock, export permissions/default-off behavior, allowed target policy and retention under 512 inserted fixture changes. Integrity check returned `ok`. The live-wrapper isolated mode also passed before VDS deployment.

## VDS evidence at 05:42 UTC

Target verified through existing SSH key and strict trusted host key. Backups of previous binaries, units and a consistent SQLite backup are root-only at `/opt/rust-sentinel/rollback-hardening-20261216`. Only Sentinel services were restarted or fault-tested.

Deployed SHA-256:

- Agent: `2476d10def84a0972affe69b6c4a863cfc5123e5b83d1f929fe9c859c9044c85`
- Collector: `5eedd841c5fdd03346728590f71c5712fba6dd640e9aa50404af181c5e16085e`
- Exporter unchanged: `c77c94bf206b46513eaa21e844fff3f9c63c1bf1bd4955863e280efb6f78116c`

`tests/live_vds.py` passed with 22 isolated E2E checks under the unprivileged service UID, plus live DB/socket/health/alerts/summary checks. The actual deployed agent consumed a synthetic sshd-tagged journal entry using test-only loopback IP 127.0.0.254. No SSH login attempt occurred. It also observed a canary change; the original file was restored. No raw live logs were exported. Fixtures used temporary databases and loopback sockets.

Collector SIGKILL: systemd recovered in the 4-second observation window, agent PID remained stable, `/health` passed, SQLite `quick_check` returned `ok`, and events remained present. Agent SIGKILL: systemd recovered; the full live test passed again afterwards. Both services ended active with `NRestarts=1` each, reflecting these deliberate failure tests. Final snapshot had 57,742 retained events and 3,445 historical alerts; these are observations, not attack counts.

## Reproduce

```bash
python3 /opt/rust-sentinel/tests/live_vds.py --bin-dir /opt/rust-sentinel --live-db /var/lib/rust-sentinel/events.sqlite --live-socket /var/lib/rust-sentinel/events.sock --live-panel http://127.0.0.1:8787
```

The wrapper temporarily grants journal read group access only to its test subprocess. It does not restart services. Run failure tests separately only when deliberately testing Sentinel recovery.

## Limits

ACK loss after a committed transaction can cause a duplicate. Pending authentication summaries and journal cursor remain in memory, so agent crashes or restart gaps can lose not-yet-delivered summaries; durable replay/exactly-once is not implemented. Journal synthetic tests prove the ingestion route, not every distribution's PAM message format. File monitoring polls and may miss changes that revert between samples. Connections are sampled metadata grouped by remote endpoint, not complete traffic accounting or a direction-aware egress policy. Row caps and WAL limits are not a strict byte quota. No Windows agent, Wazuh compatibility or superiority, long-duration load guarantee, public port, remote export or automatic blocking is claimed.

## Sources and review

Systemd's [journalctl documentation](https://www.freedesktop.org/software/systemd/man/latest/journalctl.html) informed cursor/polling review; SQLite's [WAL documentation](https://www.sqlite.org/wal.html) and [PRAGMA reference](https://www.sqlite.org/pragma.html#pragma_journal_size_limit) informed storage bounds. Antigravity reviewed sanitized design risks (ACK, retention, endpoint churn) in the foreground. Codex integrated and verified agent/collector/test subagent contributions, found the loopback collision during E2E and executed the live tests.

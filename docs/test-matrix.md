# Debian WSL verification matrix

Run only against the new Sentinel binaries. This is a local, read-only smoke
test. The authentication fixture is synthetic. No external endpoint is used.

```bash
cargo build --workspace
python3 tests/e2e_wsl.py --bin-dir target/debug
```

| Check | Evidence | Passing condition |
| --- | --- | --- |
| Collector health | `GET /health` on loopback | HTTP 200 |
| Invalid schema | One invalid NDJSON line to Unix socket | Collector stays alive |
| Process | Temporary `sleep` process | PID appears in stored event metadata |
| Listener | Temporary TCP loopback listener | Port appears in stored event metadata |
| Connection | Held loopback client/server pair | `connection_seen` stored |
| File integrity | Change explicitly watched temp file | `file_changed` stored |
| Authentication | Append synthetic SSH failure line | Sanitized event only; no raw line in DB |
| Threshold | Send four then fifth synthetic SSH events | No alert at four, one alert at five |
| Suppression | Send another five in same window | Events counted, alert remains one |
| Persistence | Restart collector using same SQLite DB | Event count and panel alerts persist |
| Collector outage | Modify watched file while collector is stopped | Agent survives and delivers change after restart |
| Agent restart | Restart agent, then modify watched file | Change reaches collector |
| Panel | Loopback `GET /api/alerts` | JSON array returned |
| Local mock webhook | Optional if implemented | Summary reaches local mock, no external traffic |

The Python harness prints only `PASS` checks. A failed assertion exits nonzero.
Store the command output and environment versions in a dated evidence file after
running it. Do not copy real auth logs, process arguments, keys or packet data.

VDS pilot is gated on every supported WSL check passing. Windows agent is not
part of this matrix.

## Recorded WSL run: 2026-12-15 23:31 UTC

- Debian 13.5, WSL2 kernel `6.18.33.1-microsoft-standard-WSL2`
- `rustc`/`cargo` 1.85.1; Python 3.13.5
- `cargo build --workspace`: pass, dev profile, 2m38s
- `python3 tests/e2e_wsl.py`: exit 0, 15/15 checks pass in 5.1s
- Checks: `agent_restart`, `auth_sanitized`, `collector_health`,
  `collector_outage_recovery`, `file_change`, `invalid_schema_survives`,
  `local_mock_delivery`, `oversize_recovery`, `panel_local`, `real_connection`,
  `real_listener`, `real_process`, `sqlite_restart`, `ssh_suppression`,
  `ssh_threshold`.

The harness used a temporary directory, Unix socket, SQLite DB, local HTTP
mock and loopback TCP pair. It sent no external traffic and retained no real
authentication log. The mock receiver accepted only a minimal alert summary.

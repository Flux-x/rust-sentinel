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
| System journal | Send synthetic message through `systemd-cat -t sshd` | Sanitized `--auth-journal` event; no raw fixture text in DB |
| Threshold | Send four then fifth synthetic SSH events | No alert at four, one alert at five |
| Suppression | Send another five in same window | Events counted, alert remains one |
| Persistence | Restart collector using same SQLite DB | Event count and panel alerts persist |
| Collector outage | Modify watched file while collector is stopped | Agent survives and delivers change after restart |
| Agent restart | Restart agent, then modify watched file | Change reaches collector |
| Panel | Loopback `GET /api/alerts` | JSON array returned |
| Local mock webhook | Optional if implemented | Summary reaches local mock, no external traffic |
| Export default | Do not invoke exporter | No JSONL/Syslog output created |
| Explicit exports | Run JSONL and Syslog exporters | Both local files nonempty, `0600`, no raw fixture text |

The Python harness prints only `PASS` checks. A failed assertion exits nonzero.
Store the command output and environment versions in a dated evidence file after
running it. Do not copy real auth logs, process arguments, keys or packet data.

VDS pilot is gated on every supported WSL check passing. Windows agent is not
part of this matrix.

## Recorded WSL run: 2026-12-15 23:31 UTC

- Debian 13.5, WSL2 kernel `6.18.33.1-microsoft-standard-WSL2`
- `rustc`/`cargo` 1.85.1; Python 3.13.5
- `cargo build --workspace`: pass, dev profile, 2m38s
- Initial `python3 tests/e2e_wsl.py`: exit 0, 15/15 checks pass in 5.1s
- Checks: `agent_restart`, `auth_sanitized`, `collector_health`,
  `collector_outage_recovery`, `file_change`, `invalid_schema_survives`,
  `local_mock_delivery`, `oversize_recovery`, `panel_local`, `real_connection`,
  `real_listener`, `real_process`, `sqlite_restart`, `ssh_suppression`,
  `ssh_threshold`.

The harness used a temporary directory, Unix socket, SQLite DB, local HTTP
mock and loopback TCP pair. It sent no external traffic and retained no real
authentication log. The mock receiver accepted only a minimal alert summary.

## Extended WSL run: 2026-12-15 23:48 UTC

- `cargo build --workspace`: pass, dev profile, 47.36s after new crates/options
- `python3 tests/e2e_wsl.py`: exit 0, 19/19 checks pass
- New passing checks: `synthetic_auth_journal`, `export_default_off`,
  `explicit_json_export`, `explicit_syslog_export`.
- The journal check used `systemd-cat -t sshd` with a synthetic loopback
  message. It performed no SSH login attempt. The exporter wrote only to
  temporary local files, verified mode `0600`, and received no real logs.

## Final release verification

- `cargo fmt --all -- --check`: pass.
- `cargo test --workspace --quiet`: 9/9 unit tests pass (agent 6, collector 2, exporter 1).
- `cargo build --release --workspace --quiet`: pass.
- `python3 tests/e2e_wsl.py --bin-dir target/release`: exit 0, 20/20 checks pass against release binaries, including journal, exporter, recovery, storage, panel and the grouped-count summary API. The summary test compares API counts with SQLite after stopping the agent to avoid a race.

## VDS live regression script

Run the isolated wrapper on Debian WSL before VDS deployment:

```bash
python3 tests/live_vds.py --isolated-only --bin-dir "$PWD/target/debug"
```

On VDS, run as root only after the pilot services are installed:

```bash
python3 tests/live_vds.py \
  --bin-dir /opt/rust-sentinel \
  --service-user rust-sentinel \
  --live-db /var/lib/rust-sentinel/events.sqlite \
  --live-socket /var/lib/rust-sentinel/events.sock \
  --live-panel http://127.0.0.1:8787 \
  --live-canary /var/lib/rust-sentinel/integrity-canary.txt
```

The script reads live SQLite counts, socket type, panel health/summary, then
submits one synthetic journald message tagged `sshd` with test-only
`127.0.0.254`. It modifies and restores only the named private canary. The
20-check isolated regression runs as `rust-sentinel` with temporary journal
access through `runuser`; it uses separate processes, socket, database and
loopback panel. It does not restart deployed services. Output contains status
and counts, no live event contents.

WSL dry run after the agent connection/listener key fix: `cargo build
--workspace` passed; `live_vds.py --isolated-only` exited 0 with
`isolated_checks_passed: 20` and `isolated_regression: PASS`.

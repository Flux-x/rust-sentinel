# Rust Sentinel

Defensive, local-only Linux telemetry prototype. Debian WSL is the first test target. The agent sends sanitized process, network metadata, watched-file integrity, and SSH failure summaries to a local Unix socket. The collector stores validated events in SQLite and exposes a loopback-only panel.

No remote collection, automatic blocking, remote actions, packet content, process arguments, or raw authentication logs.

The panel shows counts by event kind, event time, source, subject and allowed metadata, plus thresholded alerts. This prototype has no measured Wazuh feature comparison. SSH ingestion supports a file-based auth log or explicit `--auth-journal`; journal read permission is required for the latter.

JSON Lines and Syslog text export use a separate `sentinel-export` executable. It never runs with the collector or agent and creates only an explicitly named local output file with mode 0600. No automatic external destination is configured.

See `docs/` for the live test matrix and deployment status.

Latest [hardening and live evidence](docs/hardening-20261216.md): acknowledged delivery, bounded retention, explicit target policy and real VDS fault/recovery checks. Connection alerts require `--allowed-remote IP`; without it, connections are recorded without destination warnings.

On Debian, install Rust/Cargo and run `bash scripts/run-local.sh` from this directory. Pass only files you deliberately want hashed as arguments, for example `bash scripts/run-local.sh "$HOME/config.ini"`. The panel stays on `127.0.0.1:8787`; all data stays in `~/.local/state/rust-sentinel` unless `SENTINEL_STATE_DIR` is set.

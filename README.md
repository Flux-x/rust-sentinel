# Rust Sentinel

Defensive, local-only Linux telemetry prototype. Debian WSL is the first test target. The agent sends sanitized process, network metadata, watched-file integrity, and SSH failure summaries to a local Unix socket. The collector stores validated events in SQLite and exposes a loopback-only panel.

No remote collection, automatic blocking, remote actions, packet content, process arguments, or raw authentication logs.

The panel shows event time, kind, source, subject and allowed metadata, plus thresholded alerts. This prototype has no measured Wazuh feature comparison. SSH ingestion currently follows a file-based auth log; journald-only hosts need a future input adapter.

See `docs/` for the live test matrix and deployment status.

On Debian, install Rust/Cargo and run `bash scripts/run-local.sh` from this directory. Pass only files you deliberately want hashed as arguments, for example `bash scripts/run-local.sh "$HOME/config.ini"`. The panel stays on `127.0.0.1:8787`; all data stays in `~/.local/state/rust-sentinel` unless `SENTINEL_STATE_DIR` is set.

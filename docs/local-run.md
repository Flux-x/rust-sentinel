# Debian local run

Quick start after installing Rust/Cargo and Python 3: `bash scripts/run-local.sh`.
Pass files to watch as arguments, for example `bash scripts/run-local.sh "$HOME/config.ini"`.
Ctrl+C stops both processes. The state directory defaults to
`~/.local/state/rust-sentinel` and has mode 0700.

Requirements: Debian with Rust/Cargo, Python 3 and SQLite. Build from the
`rust-sentinel` directory:

```bash
cargo build --release --workspace
mkdir -p "$HOME/.local/state/sentinel"
./target/release/sentinel-collector \
  --socket "$HOME/.local/state/sentinel/events.sock" \
  --db "$HOME/.local/state/sentinel/events.sqlite" \
  --panel 127.0.0.1:8787
```

In a second terminal, start the read-only agent with *explicitly chosen* files:

```bash
./target/release/sentinel-agent \
  --socket "$HOME/.local/state/sentinel/events.sock" \
  --interval-ms 1000 \
  --watch "$HOME/example-to-monitor"
```

Open `http://127.0.0.1:8787/` locally. The collector's panel binds to
loopback, but other users on the same host can reach that loopback port. Webhook delivery is off unless `--webhook 127.0.0.1:PORT` is set
for a local test receiver. Do not point it at a remote host.

To check the whole local path with temporary files and loopback traffic:

```bash
cargo build --workspace
python3 tests/e2e_wsl.py
```

The agent needs read access to each watched file. Authentication input, when
used, should be an explicitly selected local fixture or log. The collector
stores sanitized events; inspect the schema and tests before using sensitive
production data. Stop both foreground processes with Ctrl+C.

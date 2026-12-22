# Debian local run

Quick start after installing Rust/Cargo and Python 3: `bash scripts/run-local.sh`.
Pass files to watch as arguments, for example `bash scripts/run-local.sh "$HOME/config.ini"`.
With an explicit rules file:

\`\`\`bash
SENTINEL_RULES_FILE=rules/default.toml bash scripts/run-local.sh
\`\`\`

The collector also accepts \`--rules PATH\` on its own command line. The
sample rule file is validated at startup and uses the existing alert defaults;
remote endpoint warnings are opt-in via a nonempty allowed IP list.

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

For SSH failures from the local system journal, replace `--auth-file` with
`--auth-journal`. This is opt-in and requires permission to read the journal.
It follows only entries tagged `sshd`, starting from the latest cursor; the
agent parses the message locally and emits the result/address summary.

Exports are separate and off by default. To create a local JSONL or Syslog
snapshot, explicitly run one of these commands. The output path must not
exist; the exporter creates it with mode `0600`.

```bash
./target/release/sentinel-export --db "$HOME/.local/state/sentinel/events.sqlite" \
  --format json --output "$HOME/sentinel-snapshot.jsonl"
./target/release/sentinel-export --db "$HOME/.local/state/sentinel/events.sqlite" \
  --format syslog --output "$HOME/sentinel-snapshot.syslog"
```

These are local files. The Syslog format has not been tested for Wazuh
compatibility.

For journald-based SSH logs, run the agent with `--auth-journal` instead of
`--auth-file PATH`. Grant the agent read access to the journal. Both modes emit
only a failure category and remote IP; raw messages and user names stay local.

Optional local export, never started automatically:

```bash
./target/release/sentinel-export --db "$HOME/.local/state/rust-sentinel/events.sqlite" --format json --output "$HOME/sentinel-events.jsonl"
./target/release/sentinel-export --db "$HOME/.local/state/rust-sentinel/events.sqlite" --format syslog --output "$HOME/sentinel-events.syslog"
```

Outputs must be new paths; the exporter refuses to overwrite an existing file.

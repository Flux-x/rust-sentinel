# Rust Sentinel

**Local-first Linux telemetry and alerting, built in Rust.**

A small defensive host sensor and collector for Linux servers. Designed as the observation layer alongside kernel/edge defenses such as [Magnolia Firewall](https://github.com/Flux-x/magnolia-firewall), nftables and eBPF/XDP.

> **Status:** working local-first prototype, not a Wazuh replacement or a production EDR. Sentinel detects and records events; it does not block IPs, administer the firewall, or send commands to hosts.

[Quick start](#quick-start) · [Detection rules](#detection-rules) · [Reproducible demo](docs/demo-scenario.md) · [Test evidence](docs/hardening-20261216.md) · [Open-core direction](#open-core-direction)

## Architecture

\`\`\`mermaid
flowchart LR
    A["Linux host<br/>/proc · selected files · auth summaries"] --> B["Rust agent<br/>sanitized events"]
    B -->|"Unix socket · same UID · commit ACK"| C["Rust collector<br/>TOML rules"]
    C --> D[("SQLite<br/>bounded retention")]
    C --> E["Loopback panel<br/>alerts and counts"]
    D --> F["Explicit local export<br/>JSONL / Syslog"]
    E -. "Proposed: reviewed response" .-> G["Magnolia Firewall<br/>nftables / eBPF-XDP"]
\`\`\`

The solid lines are implemented. The dashed line is an integration roadmap, not a shipped action connector. Raw authentication messages, process arguments and packet contents are not sent to the collector.

## What runs today

| Capability | Current behavior |
| --- | --- |
| Host inventory | Observe process names/IDs and executable metadata; no command-line arguments |
| Network metadata | Poll listening sockets and sampled remote endpoints; no packet capture |
| Integrity | SHA-256 comparison of explicitly selected files |
| SSH | Parse local auth failures; record failure category and remote IP summary, not the username or message |
| Collector | Validate bounded events, persist to SQLite, acknowledge committed transactions |
| Rules | TOML configuration, SSH thresholds, new listeners, file changes and opt-in remote endpoint warnings |
| Review | Loopback-only status, counts and alerts; optional loopback webhook for local tests |
| Export | On-demand JSONL/Syslog files with mode \`0600\`; no automatic off-host destination |
| Deployment | Debian WSL and Linux VDS pilot; systemd services with tested restart recovery |

## Quick start

Linux (Debian), Rust/Cargo and Python 3 for the demo. Run the collector and agent under the same service account.

\`\`\`bash
cargo build --release --workspace
bash scripts/run-local.sh
\`\`\`

The panel opens at \`http://127.0.0.1:8787/\`. State defaults to \`~/.local/state/rust-sentinel\` (mode \`0700\`). Ctrl+C stops both processes. Pass a deliberately selected file to watch if needed, for example \`bash scripts/run-local.sh "$HOME/example.ini"\`.

For a separate, disposable demonstration that uses no external destination or live authentication log:

\`\`\`bash
python3 scripts/demo-local.py --bin-dir target/release
\`\`\`

See [the local run guide](docs/local-run.md) for explicit agent and collector commands, opt-in journal mode and local export. The agent can automatically select a locally present \`/var/log/auth.log\` when no auth input is supplied; use an explicit fixture file for the isolated demo.

## Detection rules

The collector's \`--rules rules/default.toml\` loads a real, validated local policy. No rules file is required for the original defaults.

| Alert | Default condition |
| --- | --- |
| \`ssh_failures\` | 5 sanitized authentication failures for the same subject within 60 seconds |
| \`new_listener\` | First observation of a previously unknown listening endpoint |
| \`file_changed\` | Change of an explicitly watched file |
| \`unexpected_connection\` | Remote endpoint outside a configured IP allowlist; disabled in practice until an allowlist is nonempty |

Each alert can be switched off in the template. Event collection and storage continue. Repeated alerts for the same kind and subject are suppressed for 60 seconds. Remote connections are sampled and not direction-aware; this is not C2 attribution. Use exact approved IP addresses, and treat every alert as a triage signal rather than evidence of compromise.

\`\`\`bash
SENTINEL_RULES_FILE=rules/default.toml bash scripts/run-local.sh
\`\`\`

[Custom policy examples and roadmap](rules/enterprise-example.md)

## Evidence, not marketing claims

The repository includes unit tests and a local process-level E2E harness for synthetic SSH input, loopback network events, schema/size validation, persistence, recovery, retention and explicit export.

- Earlier Debian WSL release verification: 22 E2E checks; see [dated evidence](docs/hardening-20261216.md).
- Earlier Linux pilot: 22 isolated E2E checks plus live health/storage/recovery checks. A canary and synthetic journal entry were used; no live authentication logs were exported.
- Current local verification (2026-12-23): workspace check, 18 unit tests, release build and 22 end-to-end checks passed. [The fixture demo](docs/demo-scenario.md) recorded an SSH threshold alert and the two endpoint alerts, with 2.39 MiB agent RSS and 4.93 MiB collector RSS in a short local sample. No measured packet-drop capability or attack capacity is claimed.

## Security boundary

- Unix-domain ingestion checks peer UID; the socket is restricted to the service account. The loopback panel has **no application authentication**, so other local users can potentially reach it.
- No automatic blocking, remote actions, privileged eBPF attachment, internet listener or remote collector. The optional webhook is restricted to IPv4 loopback.
- No TLS/mTLS or remote enrollment is implemented. Do not expose the panel or socket to another host.
- Row retention caps and a SQLite WAL limit are not a strict disk quota. Pending agent delivery and journal cursor are in memory; restart gaps, duplicate delivery and loss remain possible.
- Polling can miss transient processes, socket changes or file changes between samples. No Windows agent or measured Wazuh compatibility/superiority.

## Open-core direction

A small, auditable local core comes first. Potential paid/custom work would be separate, explicitly scoped and tested:

- Customer-specific alert rules, allowlists, false-positive tuning and detection validation.
- Authenticated collection, mTLS, identity management, durable queues and retention policies.
- Optional operator-approved response integration with Magnolia Firewall, eBPF/XDP or nftables, with allowlists, safeguards, expiry, rollback and audit history.
- Managed Linux deployment and ongoing monitoring; compliance mapping assistance, not a certification or guarantee.

No enterprise module, regulatory certification or managed-service SLA is currently bundled. Before a public release, review repository history and licensing; the workspace declares MIT in Cargo metadata, but publication and commercial boundaries are intentional owner decisions.

## Development

\`\`\`bash
cargo check --workspace
cargo test --workspace
cargo build --release --workspace
python3 tests/e2e_wsl.py --bin-dir target/release
\`\`\`

Use the [test matrix](docs/test-matrix.md). Do not run the VDS live wrapper against a host you do not administer. Never add real credentials, auth logs, packet contents, database snapshots or personal endpoint data to Git.

**Maintainer:** [Flux-x](https://github.com/Flux-x). For project discussion or scoped commercial inquiries, use the maintainer's GitHub contact channel.

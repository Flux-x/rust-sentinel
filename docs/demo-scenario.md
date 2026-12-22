# From SSH failure summary to a reviewed response

**A reproducible, fixture-only demonstration of the detection layer.** Sentinel never sends attack packets, performs login attempts or installs firewall rules.

## Reproduce

On Debian/Linux, from the repository root:

\`\`\`bash
cargo build --release --workspace
python3 scripts/demo-local.py --bin-dir target/release
\`\`\`

The script creates a private temporary directory, a Unix socket, SQLite database, synthetic auth input and a loopback-only panel. It runs the actual agent and collector, loading a copy of \`rules/default.toml\` with a documentation-address allowlist. All fixtures are removed when the run ends. No real authentication log is read and no raw event data is printed. The agent also samples local metadata as normal, but that incidental metadata is not displayed or exported.

## Scenario and observed difference

| Step | Input / state | Expected and observed |
| --- | --- | --- |
| 1 | Four synthetic sshd failure lines, one RFC 5737 test address | Four stored failure summaries; zero threshold alerts |
| 2 | Fifth line for the same fixture | One \`ssh_failures\` alert with count 5 |
| 3 | Temporary loopback listening socket | \`new_listener\` alert |
| 4 | Synthetic connection event injected locally, using documentation addresses | \`unexpected_connection\` alert; no connection attempted |
| 5 | Review the alert | No automatic block or enforcement action |

Recorded output (2026-12-23, Debian WSL, release binaries, synthetic data):

\`\`\`text
Before: four fixture failure events, zero SSH alerts.
After: {"kind": "ssh_failures", "subject": "192.0.2.10", "count": 5}
Sanitized fixture details: {"auth_method":"failed_password","remote_addr":"192.0.2.10"}
New loopback listener alert: PASS
Unexpected remote fixture alert: PASS (no connection attempted)
Enforcement: NOT IMPLEMENTED. No firewall rules installed.
\`\`\`

The username and original log line were verified absent from stored fixture details. The address is reserved for documentation, not an observed attacker.

## Measured overhead

A two-second sample after the demo's assertions, with 250 ms agent polling:

| Process | Resident memory (RSS) | CPU during sample, % of one logical CPU |
| --- | ---: | ---: |
| Agent | 2.39 MiB | 0.50% |
| Collector | 4.93 MiB | 0.00% |

The zero CPU sample is a consequence of the two-second observation and process CPU accounting resolution; it is not a zero-cost guarantee. This is a short local sample, not a benchmark under attack, hardware-normalized measurement or production SLA.

Same source verification: \`cargo check --workspace\` passed; 18 unit tests (9 agent, 8 collector, 1 exporter) passed; release build succeeded and the 22-check local process E2E harness passed.

## What an enforcement integration would mean

\`\`\`
sanitized local event -> rule match -> reviewable alert
                                      |
                                      +-- future: verified operator approval
                                                 -> bounded policy change
                                                 -> independent validation and expiry
\`\`\`

A future connector for Magnolia Firewall, nftables or eBPF/XDP should use specific, approved actions with protected management access, allowlists, auditability, expiry and rollback. No connector, automatic action, destination classification or packet-drop before/after comparison is shipped in this repository. A real intervention trial would require a separately authorized isolated test environment. A detection alert alone is not a verdict.

# Rust Sentinel v0.1.0

The first open-source release exposes the local-first Linux telemetry prototype
as source code under the MIT License. No binaries or deployment credentials are
included in the release.

## Included

- Rust agent: process and listening-socket metadata, selected file integrity
  events, and sanitized authentication summaries.
- Rust collector: same-UID Unix-domain socket ingestion, schema and size
  validation, SQLite persistence with commit acknowledgements, configurable TOML
  detection rules, and a local loopback panel.
- Explicit local JSONL and Syslog export with restrictive output permissions.
- Reproducible synthetic demonstration, local test harnesses, deployment
  examples and documented Linux pilot evidence.

## Verification

The release baseline was checked using Cargo workspace checks, 18 unit tests,
a release build, and 22 end-to-end checks. The local fixture demo is documented
in [demo-scenario.md](demo-scenario.md); these measurements are not a throughput
benchmark or attack-mitigation demonstration.

## Limitations

This is an early prototype. There is no authenticated remote collector, TLS or
mTLS, durable agent queue, Windows agent, automatic firewall enforcement or
Wazuh compatibility claim. The local panel has no application authentication;
keep it on loopback. See the [README security boundary](../README.md#security-boundary)
for details.

Start from the source tree using the [local run guide](local-run.md).

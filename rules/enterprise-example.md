# Local rules and potential custom rule packages

This is a **roadmap and sample configuration**, not a licensed enterprise module.

## Working local profile

Save a separate TOML file and supply it to \`sentinel-collector --rules PATH\`, or set \`SENTINEL_RULES_FILE\` with the local launcher.

\`\`\`toml
[ssh_failures]
enabled = true
threshold = 5
window_seconds = 60

[new_listener]
enabled = true

[unexpected_connection]
enabled = true
# RFC 5737 documentation address, NOT a real deployment allowlist.
allowed_remote = ["198.51.100.20"]

[file_changed]
enabled = true
\`\`\`

The configuration is local, bounded to 64 KiB, denies unknown fields, validates IP addresses, and accepts only SSH threshold 1–10,000 and window 1–3,600 seconds. Threshold cannot exceed event retention. Default \`rules/default.toml\` leaves allowed_remote empty; no destination warning is generated until addresses are supplied. Repeatable \`--allowed-remote IP\` extends the file allowlist. Changes require a collector restart. A switch suppresses alerts, not event collection. Fixed 60-second alert suppression applies separately. No action field is accepted.

## Potential custom packages

| Package | Example scope | Status |
| --- | --- | --- |
| Linux baseline | Review known listening sockets, selected file hashes, SSH threshold per host | Local primitives exist; policy validation per deployment |
| Detection tuning | Remote endpoint allowlists and investigation context, exception review | Sampled connection alert exists; richer policy pending |
| Compliance mapping | Map documented observations to relevant CIS control or NIS2 evidence requirements | Future scoped consulting; not proof of compliance |
| Delivery hardening | Authenticated identity, mTLS, durable retry and external SIEM connector | Future; local JSONL/Syslog export only |
| Reviewed intervention | Human-approved, expiring policy change with allowlist, audit, rollback and fail-safe | Future; no automatic rule installation or live blocking |

A supported integration would separate evidence from enforcement and account for false positives, shared addresses and distributed attacks. A remote endpoint may be legitimate, and SSH failures may represent authorized mistakes. Do not infer compromise or automatically block based solely on an alert.

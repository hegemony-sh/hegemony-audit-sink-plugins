<!--
SPDX-FileCopyrightText: 2026 Rexonix s.r.o.
SPDX-FileContributor: Jakub Trávník <jakub.travnik@gmail.com>

SPDX-License-Identifier: AGPL-3.0-or-later
-->

# hegemony-audit-sink-plugins

[![License: AGPL-3.0-or-later](https://img.shields.io/badge/License-AGPL--3.0--or--later-blue.svg)](LICENSE)

The audit sink SDK and sink plugin wheels for
[Hegemony](https://github.com/hegemony-sh/hegemony). An **audit sink** sends
Hegemony's audit entries to an outside system, such as a SIEM (Security
Information and Event Management system) like Splunk or Elastic, or a syslog
server.

**Status: in development.** The plugin contract is drafted; no sink type
ships yet. The platform side (the audit journal and the dispatcher that calls
the sinks) is not built yet either. The repository is private for now.

| Package | What it is | Installed |
|---------|------------|-----------|
| `hegemony-audit-sink-sdk` | The plugin contract: registry protocol, event and batch types, delivery errors, injected platform services, ABI version. No dependencies. | With the platform |
| `hegemony-audit-sink-core` | The core sink types. Planned: `syslog` (TLS), `https` with Splunk HEC and Elastic presets, and `otlp`. Registers nothing yet. | With the platform |

## Scope

Sinks carry **audit entries only**: every entry in Hegemony's audit log, plus
the stream's own control events (heartbeat, gap, sink disabled). They do not
carry application logs, step output, run events or evidence. Application logs
and other services' logs are shipped with the OpenTelemetry Collector, which
the platform documents.

## How the work is split

The platform owns everything that must hold whatever a plugin does:

- the audit journal, which numbers entries in commit order with no gaps;
- the queue, retries with backoff, ordering and the per-sink position;
- redaction, data minimisation and the event format (Hegemony JSON,
  CloudEvents, OCSF, ECS or CEF);
- secrets, the TLS context and the check of where a sink may connect.

A plugin is only the transport. It receives a batch of already formatted
events, in order, and returns how many of them the receiver confirmed, or
raises `RetryableDeliveryError` or `PermanentDeliveryError`. Delivery is at
least once: each event keeps its audit entry `id`, so a receiver can drop
duplicates, and a `seq` that rises by one, so a receiver can spot a gap. See
the [SDK README](packages/audit_sink_sdk/README.md).

## Versioning

The SDK and the plugin wheels are released together under one tag, `vX.Y.Z`,
when a releasable change merges to `main` (see
[CONTRIBUTING.md](CONTRIBUTING.md#releasing)). The line is `0.x`: the contract
(`SDK_ABI_VERSION`) may change in a minor release until it reaches 1.0.

## Development

```bash
uv sync --all-packages
uv run pre-commit install --install-hooks
task ci
```

`task ci` runs lint, formatting, type checks, REUSE and licence checks, the
tests, the wheel build and a clean install of the wheels.

## Contributing, security and licence

- [CONTRIBUTING.md](CONTRIBUTING.md): setup, commit rules, releases.
- [SECURITY.md](SECURITY.md): how to report a vulnerability.
- [LICENSING.md](LICENSING.md): `AGPL-3.0-or-later`.

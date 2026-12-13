<!--
SPDX-FileCopyrightText: 2026 Rexonix s.r.o.
SPDX-FileContributor: Jakub Trávník <jakub.travnik@gmail.com>

SPDX-License-Identifier: AGPL-3.0-or-later
-->

# hegemony-audit-sink-plugins

[![License: AGPL-3.0-or-later](https://img.shields.io/badge/License-AGPL--3.0--or--later-blue.svg)](LICENSE)
[![CI](https://github.com/hegemony-sh/hegemony-audit-sink-plugins/actions/workflows/ci.yml/badge.svg?branch=main&event=push)](https://github.com/hegemony-sh/hegemony-audit-sink-plugins/actions/workflows/ci.yml)
[![REUSE status](https://api.reuse.software/badge/github.com/hegemony-sh/hegemony-audit-sink-plugins)](https://api.reuse.software/info/github.com/hegemony-sh/hegemony-audit-sink-plugins)
[![Latest release](https://img.shields.io/github/v/release/hegemony-sh/hegemony-audit-sink-plugins?label=Release)](https://github.com/hegemony-sh/hegemony-audit-sink-plugins/releases)
[![PyPI](https://img.shields.io/pypi/v/hegemony-audit-sink-sdk?label=PyPI)](https://pypi.org/project/hegemony-audit-sink-sdk/)
[![OpenSSF Scorecard](https://api.scorecard.dev/projects/github.com/hegemony-sh/hegemony-audit-sink-plugins/badge)](https://scorecard.dev/viewer/?uri=github.com/hegemony-sh/hegemony-audit-sink-plugins)

The audit sink SDK and sink plugin wheels for
[Hegemony](https://github.com/hegemony-sh/hegemony). An **audit sink** sends
Hegemony's audit entries to an outside system, such as a SIEM (Security
Information and Event Management system) like Splunk or Elastic, or a syslog
server.

**Status: in development.** The plugin contract is drafted; no sink type
ships yet. The platform side (the audit journal and the dispatcher that calls
the sinks) is not built yet either. Until a sink type ships, a release holds
only the contract, so there is nothing to install into a Hegemony instance yet.

| Package | What it is | Installed |
|---------|------------|-----------|
| [`hegemony-audit-sink-sdk`](https://pypi.org/project/hegemony-audit-sink-sdk/) | The plugin contract: registry protocol, event and batch types, delivery errors, injected platform services, ABI version. No dependencies. | With the platform |
| [`hegemony-audit-sink-core`](https://pypi.org/project/hegemony-audit-sink-core/) | The core sink types. Planned: `syslog` (TLS), `https` with Splunk HEC and Elastic presets, and `otlp`. Registers nothing yet. | With the platform |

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

A maintainer starts a release by hand (`task release:run`); merges to `main`
collect until then. A release bumps only the packages with a releasable change
since the last tag, and every plugin when the SDK changes, so package versions
can skip numbers. The tag `vX.Y.Z` names the release, which the platform pins;
each package's `CHANGELOG.md` lists its own releases (see
[CONTRIBUTING.md](CONTRIBUTING.md#releasing)). The line is `0.x`: the contract
(`SDK_ABI_VERSION`) may change in a minor release until it reaches 1.0.

The packages are published on PyPI. Every
[GitHub Release](https://github.com/hegemony-sh/hegemony-audit-sink-plugins/releases)
carries the same wheels and sdists, a `SHA256SUMS` file and a build provenance
attestation.

No Hegemony release pins this repository yet, so no platform release has been
tested with these packages.
[hegemony.sh/docs/compatibility](https://hegemony.sh/docs/compatibility) lists
it as not pinned, with its newest release, and will show the pinned release
once the platform adopts one.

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

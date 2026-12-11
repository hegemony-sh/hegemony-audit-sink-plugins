<!--
SPDX-FileCopyrightText: 2026 Rexonix s.r.o.
SPDX-FileContributor: Jakub Trávník <jakub.travnik@gmail.com>

SPDX-License-Identifier: AGPL-3.0-or-later
-->

# hegemony-audit-sink-core

The core audit sink types for Hegemony. **No sink type ships yet**: the
package registers its entry point (`core_sinks`) and nothing else, until the
platform's audit journal and dispatcher exist to test against.

Planned sink types:

| Sink type | Protocol | Notes |
| --- | --- | --- |
| `syslog` | RFC 5424 messages over TLS (RFC 5425), octet-counting framing (RFC 6587) | Optional mutual TLS. Hegemony JSON or CEF bodies. No unencrypted UDP. |
| `https` | Newline-delimited JSON batches, gzip, signed | Presets: Splunk HEC (HTTP Event Collector) with indexer acknowledgement, Elastic bulk API with the entry id as document id. |
| `otlp` | OpenTelemetry Protocol logs over HTTP | For an OpenTelemetry Collector, which can forward further. |

Later, in other packages: Microsoft Sentinel and Datadog presets, an S3 archive
sink and a Kafka sink.

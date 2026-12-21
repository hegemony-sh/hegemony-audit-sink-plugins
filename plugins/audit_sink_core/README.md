<!--
SPDX-FileCopyrightText: 2026 Rexonix s.r.o.
SPDX-FileContributor: Jakub Trávník <jakub.travnik@gmail.com>

SPDX-License-Identifier: AGPL-3.0-or-later
-->

# hegemony-audit-sink-core

The core audit sink types for Hegemony, registered under the `core_sinks`
entry point. A platform admin adds a sink of one of these types under
**Settings → Audit Streaming**; the platform formats the entries and the sink
only carries them.

| Sink type | Protocol | Formats |
| --- | --- | --- |
| `syslog` | RFC 5424 messages over TLS (RFC 5425) or plain TCP, octet-counting framing (RFC 6587). Optional mutual TLS. No UDP. | Hegemony JSON, CloudEvents, CEF |
| `https` | One HTTPS POST per batch, gzip. Body: NDJSON (a CloudEvents batch array for CloudEvents), Splunk HEC events or an Elasticsearch bulk request. | Hegemony JSON, CloudEvents |
| `otlp` | OpenTelemetry Protocol logs over HTTP, JSON encoding, one log record per entry. | Hegemony JSON, CloudEvents |
| `splunk_hec` | Preset over `https`: a HEC base URL, a HEC token, and an optional index, source and sourcetype. | Hegemony JSON, CloudEvents |
| `elastic` | Preset over `https`: a cluster URL, an API key and a data stream (`logs-hegemony.audit-default`). Each entry is created with its id as `_id`, so a resent entry is refused as a duplicate, not stored twice. | Hegemony JSON, CloudEvents |

Credentials (tokens, API keys, client certificates and keys) are secret
references the platform resolves, never values in the configuration.

## Delivery

The platform delivers at least once and in order; receivers drop repeats by
the entry's id. How each sink reports back:

- `syslog`: TCP has no acknowledgement, so a batch counts as delivered once it
  has been written and flushed. A refused connection or a timeout is retried;
  an untrusted certificate or a refused destination is permanent.
- `https` and the presets: a 2xx answer delivers the batch. 408, 425, 429 and
  5xx are retried, honouring `Retry-After`; other answers are permanent until
  the configuration changes. For Elasticsearch, the items of a bulk answer
  count: a duplicate (409) counts as delivered, a 429 or 5xx item retries from
  there, and any other item error stops the sink.
- `otlp`: a 2xx answer delivers the batch, and records the collector reports as
  rejected are logged, not resent. 429, 502, 503 and 504 are retried (the
  codes the OTLP specification names); others are permanent.

Each type's connection test checks the destination and TLS without sending an
entry: `syslog` opens and closes a connection, `https` sends a `HEAD`
(refused credentials fail it), and `otlp` posts an empty export request.

Not yet: Splunk indexer acknowledgement, signed HTTPS bodies, and OTLP over
gRPC. Later, in other packages: Microsoft Sentinel and Datadog presets, an S3
archive sink and a Kafka sink.

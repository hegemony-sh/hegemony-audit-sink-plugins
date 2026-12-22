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
the entry's id.

Every sink retries a refused connection, a timeout and a receiver that hangs up
during the TLS handshake. An untrusted certificate, a receiver that does not
speak TLS and a refused destination are permanent: the sink stops until its
configuration changes. How each sink reports back:

- `syslog`: TCP has no acknowledgement, so a batch counts as delivered once it
  has been written and flushed. A receiver that stops reading is retried (the
  connection is aborted after 20 seconds).
- `https` and the presets: a 2xx answer delivers the batch. 408, 425, 429 and
  5xx are retried, honouring `Retry-After`; other answers are permanent until
  the configuration changes. For Elasticsearch, the items of a bulk answer
  count: a duplicate (409) counts as delivered, a 429 or 5xx item retries from
  there, and any other item error stops the sink.
- `otlp`: a 2xx answer delivers the batch. If the collector reports rejected
  records (`partialSuccess`), it does not say which, so the sink stops and the
  whole batch stays held, as for a refused Elasticsearch item. 429, 502, 503
  and 504 are retried (the codes the OTLP specification names); others are
  permanent.

Error messages name the HTTP status and, where the receiver gives one, a short
error code (such as Elasticsearch's error type). They never quote the
receiver's error text, which can repeat part of the request.

## Platform version

These sinks need audit sink SDK ABI 2 (`resolve_destination`). On a platform
that offers an older ABI the plugin refuses to load, with an error naming both
versions, rather than loading and failing every delivery.

## Connecting

Every connection starts with the platform's destination check: the platform
looks the host name up, refuses loopback, link-local and cloud metadata
addresses, and returns the addresses it checked. The sink connects to those
addresses, so the name is not looked up a second time, and uses the host name
for TLS (SNI and the certificate check) and the HTTP `Host` header. When a
name has several addresses, the next one is tried if a connection is refused.

The `https` and `otlp` sinks ignore the `HTTP_PROXY`, `HTTPS_PROXY` and
`NO_PROXY` environment variables and do not follow redirects, so neither can
route around the destination check. A deployment that reaches its SIEM only
through an HTTP proxy cannot use them yet; use `syslog`, or a log forwarder
inside the network.

Each type's connection test checks the destination and TLS without sending an
entry: `syslog` opens and closes a connection, `https` sends a `HEAD`
(refused credentials fail it), and `otlp` posts an empty export request.

Not yet: Splunk indexer acknowledgement, signed HTTPS bodies, and OTLP over
gRPC. Later, in other packages: Microsoft Sentinel and Datadog presets, an S3
archive sink and a Kafka sink.

# SPDX-FileCopyrightText: 2026 Rexonix s.r.o.
# SPDX-FileContributor: Jakub Trávník <jakub.travnik@gmail.com>
#
# SPDX-License-Identifier: AGPL-3.0-or-later

"""Core audit sinks for Hegemony.

- ``syslog``: RFC 5424 messages over TLS (RFC 5425) or TCP, octet-counting
  framing (RFC 6587), optional mutual TLS; Hegemony JSON, CloudEvents or CEF.
- ``https``: event batches in one HTTPS POST, gzip; NDJSON, Splunk HEC or
  Elasticsearch bulk bodies.
- ``otlp``: OpenTelemetry Protocol logs over HTTP (JSON encoding).
- ``splunk_hec`` and ``elastic``: presets over ``https``.
"""

from __future__ import annotations

from hegemony_audit_sink_sdk import AuditSinkPluginRegistry

from . import https, otlp, presets, syslog

#: The oldest platform ABI these sinks run on: they call
#: ``AuditSinkServices.resolve_destination``, added in ABI 2.
REQUIRED_ABI = 2


def register(registry: AuditSinkPluginRegistry) -> None:
    """Register the core sink types and presets.

    Refuses a platform older than ``REQUIRED_ABI``, so the plugin fails to
    load with a clear message instead of failing every delivery later.
    """
    if registry.api_version < REQUIRED_ABI:
        raise RuntimeError(
            f"hegemony-audit-sink-core needs audit sink SDK ABI {REQUIRED_ABI} or later; "
            f"this platform offers ABI {registry.api_version}"
        )
    registry.register_sink_type(
        sink_type=syslog.SINK_TYPE,
        display_name="Syslog",
        description="RFC 5424 syslog over TLS (RFC 5425) or TCP, one message per entry.",
        formats=syslog.FORMATS,
        send_batch=syslog.send_batch,
        check=syslog.check,
        config_schema=syslog.CONFIG_SCHEMA,
        max_batch_events=500,
        max_batch_bytes=1_000_000,
    )
    registry.register_sink_type(
        sink_type=https.SINK_TYPE,
        display_name="HTTPS",
        description="Batches of entries in one HTTPS POST: NDJSON, Splunk HEC or Elasticsearch bulk.",
        formats=https.FORMATS,
        send_batch=https.send_batch,
        check=https.check,
        config_schema=https.CONFIG_SCHEMA,
        max_batch_events=500,
        max_batch_bytes=1_000_000,
    )
    registry.register_sink_type(
        sink_type=otlp.SINK_TYPE,
        display_name="OpenTelemetry (OTLP)",
        description="OTLP/HTTP logs to an OpenTelemetry collector, one log record per entry.",
        formats=otlp.FORMATS,
        send_batch=otlp.send_batch,
        check=otlp.check,
        config_schema=otlp.CONFIG_SCHEMA,
        max_batch_events=500,
        max_batch_bytes=1_000_000,
    )
    registry.register_preset(
        sink_type="splunk_hec",
        display_name="Splunk (HTTP Event Collector)",
        description="Splunk HEC over HTTPS with a HEC token.",
        base_sink_type=https.SINK_TYPE,
        build_config=presets.splunk_hec_config,
        config_schema=presets.SPLUNK_SCHEMA,
    )
    registry.register_preset(
        sink_type="elastic",
        display_name="Elasticsearch",
        description="Elasticsearch bulk API with an API key; duplicates are dropped by entry id.",
        base_sink_type=https.SINK_TYPE,
        build_config=presets.elastic_config,
        config_schema=presets.ELASTIC_SCHEMA,
    )

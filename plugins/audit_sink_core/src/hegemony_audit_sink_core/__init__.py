# SPDX-FileCopyrightText: 2026 Rexonix s.r.o.
# SPDX-FileContributor: Jakub Trávník <jakub.travnik@gmail.com>
#
# SPDX-License-Identifier: AGPL-3.0-or-later

"""Core audit sinks for Hegemony.

The sinks are not written yet: they need the platform's audit journal and
dispatcher to test against. register therefore registers nothing today. The
planned sink types, in order:

- ``syslog``: RFC 5424 messages over TLS (RFC 5425) with octet-counting
  framing (RFC 6587), optional mutual TLS; Hegemony JSON or CEF bodies.
- ``https``: newline-delimited JSON batches, gzip, signed; presets for Splunk
  HEC (HTTP Event Collector) and Elastic over it.
- ``otlp``: OpenTelemetry Protocol logs.
"""

from __future__ import annotations

from hegemony_audit_sink_sdk import AuditSinkPluginRegistry


def register(registry: AuditSinkPluginRegistry) -> None:
    """Register the core sink types (none yet; see the module docstring)."""
    del registry

# SPDX-FileCopyrightText: 2026 Rexonix s.r.o.
# SPDX-FileContributor: Jakub Trávník <jakub.travnik@gmail.com>
#
# SPDX-License-Identifier: AGPL-3.0-or-later

"""The ``otlp`` sink: OpenTelemetry Protocol logs over HTTP, JSON encoding.

Each event becomes one log record in an ``ExportLogsServiceRequest`` POSTed
to the collector's ``/v1/logs`` endpoint (OTLP/HTTP with
``application/json``). The record's body is the platform's event body as a
string; ``event.name``, ``hegemony.audit.seq`` and ``hegemony.audit.id`` are
attributes, and the resource names the service and the instance.

A 2xx answer accepts the batch, unless ``partialSuccess`` reports rejected
records: the answer does not say which, so the whole batch fails permanently
and stays held for an administrator (the specification forbids resending it).
429, 502, 503 and 504
are retried (the retryable codes of the OTLP specification), honouring
``Retry-After``; anything else is permanent.
"""

from __future__ import annotations

import gzip
import json
from typing import Any

import httpx

from hegemony_audit_sink_sdk import (
    AuditEvent,
    AuditEventBatch,
    AuditSinkContext,
    BatchAck,
    EventFormat,
    PermanentDeliveryError,
    RetryableDeliveryError,
    Severity,
)

from ._common import (
    TLS_CLIENT_FIELDS,
    client_ssl_context,
    config_bool,
    config_str,
    connection_error,
    destination,
    https_url,
    pinned_request,
    response_detail,
    retry_after_seconds,
    secret_ref_field,
)

SINK_TYPE = "otlp"
REQUEST_TIMEOUT_SECONDS = 25.0
_RETRYABLE_STATUS = frozenset({429, 502, 503, 504})

#: RFC 5424 severity to OpenTelemetry SeverityNumber and SeverityText.
_SEVERITY: dict[Severity, tuple[int, str]] = {
    Severity.DEBUG: (5, "DEBUG"),
    Severity.INFORMATIONAL: (9, "INFO"),
    Severity.NOTICE: (10, "INFO2"),
    Severity.WARNING: (13, "WARN"),
    Severity.ERROR: (17, "ERROR"),
    Severity.CRITICAL: (21, "FATAL"),
    Severity.ALERT: (22, "FATAL2"),
    Severity.EMERGENCY: (23, "FATAL3"),
}

CONFIG_SCHEMA: dict[str, Any] = {
    "type": "object",
    "properties": {
        "url": {
            "type": "string",
            "title": "URL",
            "description": "OTLP/HTTP logs endpoint, for example https://collector:4318/v1/logs",
        },
        "header_name": {
            "type": "string",
            "title": "Auth header",
            "description": "Header that carries the token, if the collector needs one",
            "default": "Authorization",
        },
        "token": secret_ref_field("Token", "Header value, as a secret reference"),
        "token_prefix": {
            "type": "string",
            "title": "Token prefix",
            "description": "Text before the token, such as 'Bearer'",
            "default": "Bearer",
        },
        "service_name": {
            "type": "string",
            "title": "Service name",
            "description": "service.name of the resource",
            "default": "hegemony",
        },
        "gzip": {
            "type": "boolean",
            "title": "Compress",
            "description": "Send the body gzip-compressed",
            "default": True,
        },
        **TLS_CLIENT_FIELDS,
    },
    "required": ["url"],
}


def _attribute(key: str, value: str | int) -> dict[str, Any]:
    if isinstance(value, int):
        return {"key": key, "value": {"intValue": str(value)}}
    return {"key": key, "value": {"stringValue": value}}


def _record(event: AuditEvent) -> dict[str, Any]:
    number, text = _SEVERITY.get(event.severity, (10, "INFO2"))
    nanos = str(int(event.time.timestamp() * 1_000_000) * 1000)
    return {
        "timeUnixNano": nanos,
        "observedTimeUnixNano": nanos,
        "severityNumber": number,
        "severityText": text,
        "eventName": f"hegemony.audit.{event.event_type}",
        "body": {"stringValue": event.body.decode("utf-8", errors="replace")},
        "attributes": [
            _attribute("event.name", f"hegemony.audit.{event.event_type}"),
            _attribute("hegemony.audit.seq", event.seq),
            _attribute("hegemony.audit.id", event.id),
        ],
    }


def build_body(config: dict[str, Any], batch: AuditEventBatch, *, instance_id: str) -> bytes:
    resource = [
        _attribute("service.name", config_str(config, "service_name", "hegemony") or "hegemony"),
        _attribute("service.instance.id", instance_id),
    ]
    request = {
        "resourceLogs": [
            {
                "resource": {"attributes": resource},
                "scopeLogs": [
                    {
                        "scope": {"name": "hegemony.audit"},
                        "logRecords": [_record(event) for event in batch.events],
                    }
                ],
            }
        ]
    }
    return json.dumps(request, separators=(",", ":"), ensure_ascii=False).encode()


class _Request:
    """A prepared export: client, URL, host name, vetted addresses and headers."""

    def __init__(
        self,
        client: httpx.AsyncClient,
        url: str,
        host: str,
        addresses: list[str],
        headers: dict[str, str],
    ) -> None:
        self.client, self.url, self.host = client, url, host
        self.addresses, self.headers = addresses, headers

    async def post(self, content: bytes) -> httpx.Response:
        try:
            async with self.client:
                return await pinned_request(
                    self.client,
                    "POST",
                    self.url,
                    host=self.host,
                    addresses=self.addresses,
                    headers=self.headers,
                    content=content,
                )
        except httpx.HTTPError as exc:
            raise connection_error(exc, "otlp") from exc


async def _prepare(ctx: AuditSinkContext) -> _Request:
    try:
        url, host, port = https_url(ctx.config)
        addresses = await destination(ctx, host, port, "otlp")
        headers = {"User-Agent": "hegemony-audit-sink", "Content-Type": "application/json"}
        ref = ctx.services.validate_secret_ref(ctx.config.get("token"), field_name="token")
        token = await ctx.services.resolve_secret_ref(ref, source="audit_sink.otlp")
        if token:
            prefix = config_str(ctx.config, "token_prefix", "Bearer")
            name = config_str(ctx.config, "header_name", "Authorization") or "Authorization"
            headers[name] = f"{prefix} {token}" if prefix else token
        tls = await client_ssl_context(ctx)
    except ValueError as exc:
        raise PermanentDeliveryError(f"otlp: {exc}") from exc
    client = httpx.AsyncClient(
        verify=tls, timeout=REQUEST_TIMEOUT_SECONDS, follow_redirects=False, trust_env=False
    )
    return _Request(client, url, host, addresses, headers)


async def send_batch(ctx: AuditSinkContext, batch: AuditEventBatch) -> BatchAck:
    body = build_body(ctx.config, batch, instance_id=ctx.instance_id)
    request = await _prepare(ctx)
    if config_bool(ctx.config, "gzip", True):
        body = gzip.compress(body, compresslevel=6)
        request.headers["Content-Encoding"] = "gzip"
    response = await request.post(body)
    _raise_for_status(response)
    try:
        rejected = int(response.json().get("partialSuccess", {}).get("rejectedLogRecords", 0))
    except (ValueError, AttributeError, TypeError):
        rejected = 0
    if rejected > 0:
        # The count does not say which records, so none is confirmed.
        raise PermanentDeliveryError(
            f"otlp: the collector rejected {rejected} of {len(batch.events)} records"
        )
    return BatchAck(accepted=len(batch.events))


def _raise_for_status(response: httpx.Response) -> None:
    """Nothing for a 2xx; a retryable error for the OTLP retryable codes; else permanent."""
    status = response.status_code
    if 200 <= status < 300:
        return
    message = f"otlp: {response_detail(response)}"
    if status in _RETRYABLE_STATUS:
        raise RetryableDeliveryError(
            message, retry_after=retry_after_seconds(response.headers.get("Retry-After"))
        )
    raise PermanentDeliveryError(message)


async def check(ctx: AuditSinkContext) -> None:
    """Send an empty export request: a collector answers it without storing anything."""
    request = await _prepare(ctx)
    response = await request.post(b'{"resourceLogs":[]}')
    _raise_for_status(response)


FORMATS = (EventFormat.HEGEMONY_JSON, EventFormat.CLOUDEVENTS_JSON)

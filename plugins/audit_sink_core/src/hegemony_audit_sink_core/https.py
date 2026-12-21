# SPDX-FileCopyrightText: 2026 Rexonix s.r.o.
# SPDX-FileContributor: Jakub Trávník <jakub.travnik@gmail.com>
#
# SPDX-License-Identifier: AGPL-3.0-or-later

"""The ``https`` sink: event batches in one HTTPS POST, optionally gzip-compressed.

The body depends on ``envelope``:

- ``ndjson``: one event body per line (``application/x-ndjson``); for
  ``cloudevents.v1`` a JSON array instead (``application/cloudevents-batch+json``,
  the CloudEvents HTTP batch mode).
- ``splunk_hec``: Splunk HTTP Event Collector events, each body wrapped as
  ``{"time": …, "host": …, "event": <body>}`` with the configured index,
  source and sourcetype.
- ``elastic_bulk``: the Elasticsearch bulk API, a ``create`` action per event
  whose ``_id`` is the entry's id, so a resent event is refused as a
  duplicate instead of stored twice. The document gains ``@timestamp``.

A 2xx answer accepts the batch (for ``elastic_bulk``, up to the first item
that failed with anything but a duplicate). 408, 429 and 5xx are retried,
honouring ``Retry-After``; any other answer is permanent until the
configuration changes.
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
)

from ._common import (
    TLS_CLIENT_FIELDS,
    client_ssl_context,
    config_bool,
    config_str,
    connection_error,
    destination,
    error_code,
    https_url,
    pinned_request,
    response_detail,
    retry_after_seconds,
    secret_ref_field,
)

SINK_TYPE = "https"
ENVELOPES = ("ndjson", "splunk_hec", "elastic_bulk")
REQUEST_TIMEOUT_SECONDS = 25.0
_RETRYABLE_STATUS = frozenset({408, 425, 429})

CONFIG_SCHEMA: dict[str, Any] = {
    "type": "object",
    "properties": {
        "url": {
            "type": "string",
            "title": "URL",
            "description": "https:// address the batches are POSTed to",
        },
        "token": secret_ref_field(
            "Token", "Credential sent in the auth header, as a secret reference"
        ),
        "auth_header": {
            "type": "string",
            "title": "Auth header",
            "description": "Header that carries the token",
            "default": "Authorization",
        },
        "token_prefix": {
            "type": "string",
            "title": "Token prefix",
            "description": "Text before the token, such as 'Bearer' or 'Splunk'",
            "default": "Bearer",
        },
        "envelope": {
            "type": "string",
            "title": "Body",
            "description": "ndjson, splunk_hec or elastic_bulk",
            "enum": list(ENVELOPES),
            "default": "ndjson",
        },
        "gzip": {
            "type": "boolean",
            "title": "Compress",
            "description": "Send the body gzip-compressed",
            "default": True,
        },
        "index": {"type": "string", "title": "Index", "description": "Splunk or Elastic index"},
        "source": {"type": "string", "title": "Source", "description": "Splunk source"},
        "sourcetype": {
            "type": "string",
            "title": "Source type",
            "description": "Splunk sourcetype",
        },
        **TLS_CLIENT_FIELDS,
    },
    "required": ["url"],
}


def _iso(event: AuditEvent) -> str:
    return event.time.isoformat().replace("+00:00", "Z")


def build_body(
    config: dict[str, Any], batch: AuditEventBatch, *, instance_id: str
) -> tuple[bytes, str]:
    """The request body and its content type for ``batch``."""
    envelope = config_str(config, "envelope", "ndjson")
    if envelope == "ndjson":
        if batch.format == EventFormat.CLOUDEVENTS_JSON:
            body = b"[" + b",".join(event.body for event in batch.events) + b"]"
            return body, "application/cloudevents-batch+json"
        return b"".join(event.body + b"\n" for event in batch.events), "application/x-ndjson"
    if envelope == "splunk_hec":
        meta = {"host": instance_id}
        for key in ("index", "source", "sourcetype"):
            if config_str(config, key):
                meta[key] = config_str(config, key)
        parts = []
        for event in batch.events:
            head = json.dumps({"time": round(event.time.timestamp(), 3), **meta})
            parts.append(head[:-1].encode() + b',"event":' + event.body + b"}")
        return b"\n".join(parts), "application/json"
    if envelope == "elastic_bulk":
        index = config_str(config, "index")
        if not index:
            raise PermanentDeliveryError("https: 'index' is required for elastic_bulk")
        lines = []
        for event in batch.events:
            document = json.loads(event.body)
            if not isinstance(document, dict):
                raise PermanentDeliveryError("https: elastic_bulk needs JSON object events")
            document = {"@timestamp": _iso(event), **document}
            action = {"create": {"_index": index, "_id": event.id}}
            lines.append(json.dumps(action, separators=(",", ":")))
            lines.append(json.dumps(document, separators=(",", ":"), ensure_ascii=False))
        return ("\n".join(lines) + "\n").encode(), "application/x-ndjson"
    raise PermanentDeliveryError(f"https: unknown envelope '{envelope}'")


async def _headers(ctx: AuditSinkContext) -> dict[str, str]:
    headers = {"User-Agent": "hegemony-audit-sink", "X-Hegemony-Instance": ctx.instance_id}
    ref = ctx.services.validate_secret_ref(ctx.config.get("token"), field_name="token")
    token = await ctx.services.resolve_secret_ref(ref, source="audit_sink.https")
    if token:
        prefix = config_str(ctx.config, "token_prefix", "Bearer")
        name = config_str(ctx.config, "auth_header", "Authorization") or "Authorization"
        headers[name] = f"{prefix} {token}" if prefix else token
    return headers


class _Target:
    """Where a request goes: the URL, its host name and the vetted addresses."""

    def __init__(self, client: httpx.AsyncClient, url: str, host: str, addresses: list[str]):
        self.client, self.url, self.host, self.addresses = client, url, host, addresses

    async def request(
        self, method: str, headers: dict[str, str], content: bytes | None = None
    ) -> httpx.Response:
        try:
            async with self.client:
                return await pinned_request(
                    self.client,
                    method,
                    self.url,
                    host=self.host,
                    addresses=self.addresses,
                    headers=headers,
                    content=content,
                )
        except httpx.HTTPError as exc:
            raise connection_error(exc, "https") from exc


async def _target(ctx: AuditSinkContext) -> _Target:
    url, host, port = https_url(ctx.config)
    addresses = await destination(ctx, host, port, "https")
    tls = await client_ssl_context(ctx)
    client = httpx.AsyncClient(
        verify=tls, timeout=REQUEST_TIMEOUT_SECONDS, follow_redirects=False, trust_env=False
    )
    return _Target(client, url, host, addresses)


def _elastic_accepted(response: httpx.Response, sent: int) -> int:
    """Events accepted from the start of an Elasticsearch bulk answer.

    The answer must look like one: an object with a boolean ``errors`` and,
    when it is true, an ``items`` list of results with integer statuses. A
    proxy that answers 200 with anything else has stored nothing, so the
    batch is retried, keeping the events already confirmed.
    """
    try:
        payload = response.json()
    except ValueError as exc:
        raise RetryableDeliveryError("https: the bulk answer is not JSON") from exc
    if not isinstance(payload, dict) or not isinstance(payload.get("errors"), bool):
        raise RetryableDeliveryError("https: the answer is not an Elasticsearch bulk answer")
    if not payload["errors"]:
        return sent
    items = payload.get("items")
    if not isinstance(items, list):
        raise RetryableDeliveryError("https: the bulk answer has no items")
    accepted = 0
    for item in items[:sent]:
        result = next(iter(item.values()), None) if isinstance(item, dict) and item else None
        if not isinstance(result, dict):
            raise RetryableDeliveryError("https: a bulk item has no result", accepted=accepted)
        status = result.get("status")
        if not isinstance(status, int) or isinstance(status, bool):
            raise RetryableDeliveryError("https: a bulk item has no status", accepted=accepted)
        if 200 <= status < 300 or status == 409:  # 409: stored by an earlier send
            accepted += 1
            continue
        # Only a short error type: the reason can quote the value it could not parse.
        error = result.get("error")
        kind = error_code(error.get("type")) if isinstance(error, dict) else None
        reason = f"status {status}" + (f" ({kind})" if kind else "")
        if status == 429 or status >= 500:
            raise RetryableDeliveryError(f"https: Elasticsearch: {reason}", accepted=accepted)
        raise PermanentDeliveryError(
            f"https: Elasticsearch refused an event: {reason}", accepted=accepted
        )
    return accepted


def _raise_for_status(response: httpx.Response) -> None:
    status = response.status_code
    if 200 <= status < 300:
        return
    message = f"https: {response_detail(response)}"
    if status in _RETRYABLE_STATUS or status >= 500:
        raise RetryableDeliveryError(
            message, retry_after=retry_after_seconds(response.headers.get("Retry-After"))
        )
    raise PermanentDeliveryError(message)


async def send_batch(ctx: AuditSinkContext, batch: AuditEventBatch) -> BatchAck:
    try:
        body, content_type = build_body(ctx.config, batch, instance_id=ctx.instance_id)
        headers = await _headers(ctx)
        target = await _target(ctx)
    except ValueError as exc:
        raise PermanentDeliveryError(f"https: {exc}") from exc
    headers["Content-Type"] = content_type
    if config_bool(ctx.config, "gzip", True):
        body = gzip.compress(body, compresslevel=6)
        headers["Content-Encoding"] = "gzip"
    response = await target.request("POST", headers, body)
    _raise_for_status(response)
    if config_str(ctx.config, "envelope", "ndjson") == "elastic_bulk":
        return BatchAck(accepted=_elastic_accepted(response, len(batch.events)))
    return BatchAck(accepted=len(batch.events))


async def check(ctx: AuditSinkContext) -> None:
    """Connect, complete TLS and send a HEAD request; refused credentials fail it."""
    try:
        headers = await _headers(ctx)
        target = await _target(ctx)
    except ValueError as exc:
        raise PermanentDeliveryError(f"https: {exc}") from exc
    response = await target.request("HEAD", headers)
    if response.status_code in (401, 403):
        raise PermanentDeliveryError(f"https: HTTP {response.status_code}: credentials refused")
    if response.status_code >= 500:
        raise RetryableDeliveryError(f"https: HTTP {response.status_code}")


FORMATS = (EventFormat.HEGEMONY_JSON, EventFormat.CLOUDEVENTS_JSON)

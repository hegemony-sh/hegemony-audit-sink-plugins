# SPDX-FileCopyrightText: 2026 Rexonix s.r.o.
# SPDX-FileContributor: Jakub Trávník <jakub.travnik@gmail.com>
#
# SPDX-License-Identifier: AGPL-3.0-or-later

"""The ``syslog`` sink: RFC 5424 messages over TLS (RFC 5425) or TCP.

Each event is one RFC 5424 message with octet-counting framing (RFC 6587,
section 3.4.1), so a body may hold any character. The message carries the
platform's event body as MSG: a Hegemony JSON or CloudEvents object, or a CEF
line. ``MSGID`` is the event type and the structured data names the entry's
``seq`` and ``id`` so a receiver can order and de-duplicate.

TCP gives no application-level acknowledgement: a batch counts as accepted
once it has been written and flushed. Plain TCP sends the audit log in clear
text; use it only on a trusted network or for a local test receiver.
"""

from __future__ import annotations

import asyncio
import contextlib
from datetime import UTC
from typing import Any

from hegemony_audit_sink_sdk import (
    AuditEvent,
    AuditEventBatch,
    AuditSinkContext,
    BatchAck,
    EventFormat,
    PermanentDeliveryError,
)

from ._common import TLS_CLIENT_FIELDS, client_ssl_context, config_int, config_str, connection_error

SINK_TYPE = "syslog"
#: Private-use structured data ID (RFC 5424 section 7.2.2 needs an enterprise number
#: for a registered one; "@32473" is the documentation number from RFC 5612).
SD_ID = "hegemony@32473"
#: Facility 13, "log audit".
DEFAULT_FACILITY = 13
CONNECT_TIMEOUT_SECONDS = 10.0

CONFIG_SCHEMA: dict[str, Any] = {
    "type": "object",
    "properties": {
        "host": {"type": "string", "title": "Host", "description": "Syslog receiver host name"},
        "port": {
            "type": "integer",
            "title": "Port",
            "description": "6514 for syslog over TLS, often 514 or 601 for TCP",
            "default": 6514,
            "minimum": 1,
            "maximum": 65535,
        },
        "transport": {
            "type": "string",
            "title": "Transport",
            "description": "tls (RFC 5425) or plain tcp, which sends the log unencrypted",
            "enum": ["tls", "tcp"],
            "default": "tls",
        },
        "facility": {
            "type": "integer",
            "title": "Facility",
            "description": "Syslog facility number; 13 is log audit, 10 authpriv",
            "default": DEFAULT_FACILITY,
            "minimum": 0,
            "maximum": 23,
        },
        "app_name": {
            "type": "string",
            "title": "App name",
            "description": "RFC 5424 APP-NAME",
            "default": "hegemony",
        },
        **TLS_CLIENT_FIELDS,
    },
    "required": ["host"],
}


def _header_value(value: str, limit: int) -> str:
    """An RFC 5424 header field: printable ASCII without spaces, or ``-``."""
    cleaned = "".join(ch for ch in value if 33 <= ord(ch) <= 126)[:limit]
    return cleaned or "-"


def _sd_value(value: str) -> str:
    return value.replace("\\", "\\\\").replace('"', '\\"').replace("]", "\\]")


def format_message(event: AuditEvent, *, facility: int, hostname: str, app_name: str) -> bytes:
    """One RFC 5424 message, octet-count framed (``LEN SP MSG``)."""
    pri = facility * 8 + int(event.severity)
    timestamp = event.time.astimezone(UTC).isoformat(timespec="microseconds").replace("+00:00", "Z")
    sd = f'[{SD_ID} seq="{event.seq}" id="{_sd_value(event.id)}"]'
    header = (
        f"<{pri}>1 {timestamp} {_header_value(hostname, 255)} {_header_value(app_name, 48)} "
        f"- {_header_value(event.event_type, 32)} {sd} "
    )
    message = header.encode("utf-8") + event.body
    return str(len(message)).encode("ascii") + b" " + message


def _settings(ctx: AuditSinkContext) -> tuple[str, int, str, int, str]:
    host = config_str(ctx.config, "host")
    if not host:
        raise PermanentDeliveryError("syslog: 'host' is required")
    try:
        port = config_int(ctx.config, "port", 6514)
        facility = config_int(ctx.config, "facility", DEFAULT_FACILITY)
    except ValueError as exc:
        raise PermanentDeliveryError(f"syslog: {exc}") from exc
    transport = config_str(ctx.config, "transport", "tls")
    if transport not in ("tls", "tcp"):
        raise PermanentDeliveryError("syslog: 'transport' must be tls or tcp")
    if not 0 <= facility <= 23:
        raise PermanentDeliveryError("syslog: 'facility' must be 0 to 23")
    return host, port, transport, facility, config_str(ctx.config, "app_name", "hegemony")


async def _connect(
    ctx: AuditSinkContext, host: str, port: int, transport: str
) -> tuple[asyncio.StreamReader, asyncio.StreamWriter]:
    where = f"syslog {host}:{port}"
    try:
        ctx.services.check_destination(host, port)
        tls = await client_ssl_context(ctx) if transport == "tls" else None
        async with asyncio.timeout(CONNECT_TIMEOUT_SECONDS):
            return await asyncio.open_connection(
                host, port, ssl=tls, server_hostname=host if tls else None
            )
    except ValueError as exc:
        raise PermanentDeliveryError(f"{where}: {exc}") from exc
    except Exception as exc:
        raise connection_error(exc, where) from exc


async def _close(writer: asyncio.StreamWriter) -> None:
    writer.close()
    with contextlib.suppress(Exception):
        await writer.wait_closed()


async def send_batch(ctx: AuditSinkContext, batch: AuditEventBatch) -> BatchAck:
    """Write every event of the batch on one connection, then close it."""
    host, port, transport, facility, app_name = _settings(ctx)
    _, writer = await _connect(ctx, host, port, transport)
    try:
        frames = b"".join(
            format_message(event, facility=facility, hostname=ctx.instance_id, app_name=app_name)
            for event in batch.events
        )
        writer.write(frames)
        await writer.drain()
    except Exception as exc:
        raise connection_error(exc, f"syslog {host}:{port}") from exc
    finally:
        await _close(writer)
    return BatchAck(accepted=len(batch.events))


async def check(ctx: AuditSinkContext) -> None:
    """Open a connection (and a TLS session) and close it again."""
    host, port, transport, _, _ = _settings(ctx)
    _, writer = await _connect(ctx, host, port, transport)
    await _close(writer)


FORMATS = (EventFormat.HEGEMONY_JSON, EventFormat.CLOUDEVENTS_JSON, EventFormat.CEF)

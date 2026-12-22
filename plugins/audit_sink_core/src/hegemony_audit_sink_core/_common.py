# SPDX-FileCopyrightText: 2026 Rexonix s.r.o.
# SPDX-FileContributor: Jakub Trávník <jakub.travnik@gmail.com>
#
# SPDX-License-Identifier: AGPL-3.0-or-later

"""Pieces the core sinks share: config schema fragments, connecting and error mapping."""

from __future__ import annotations

import email.utils
import http
import math
import re
import ssl
from collections.abc import Iterator
from datetime import UTC, datetime
from typing import Any
from urllib.parse import urlsplit

import httpx

from hegemony_audit_sink_sdk import (
    AuditSinkContext,
    PermanentDeliveryError,
    RetryableDeliveryError,
)

#: Longest text quoted in an error.
MAX_DETAIL_CHARS = 300
#: An error code a receiver may name in its answer, safe to quote: no event content.
_ERROR_CODE = re.compile(r"^[A-Za-z0-9_.:-]{1,64}$")


def secret_ref_field(title: str, description: str) -> dict[str, Any]:
    """A config property that holds a secret reference, never the value."""
    return {"type": "string", "title": title, "description": description, "x_secret_ref": True}


TLS_CLIENT_FIELDS: dict[str, Any] = {
    "client_cert_ref": secret_ref_field(
        "Client certificate", "PEM certificate for mutual TLS, as a secret reference."
    ),
    "client_key_ref": secret_ref_field(
        "Client key", "PEM private key for mutual TLS, as a secret reference."
    ),
}


def config_str(config: dict[str, Any], name: str, default: str = "") -> str:
    value = config.get(name)
    return default if value is None else str(value).strip()


def config_int(config: dict[str, Any], name: str, default: int) -> int:
    value = config.get(name)
    if value is None or value == "":
        return default
    if isinstance(value, bool) or not isinstance(value, int | str):
        raise ValueError(f"'{name}' must be a whole number")
    return int(value)


def config_bool(config: dict[str, Any], name: str, default: bool) -> bool:
    value = config.get(name)
    return default if value is None else bool(value)


def https_url(config: dict[str, Any], name: str = "url") -> tuple[str, str, int]:
    """The URL and its host and port; only ``https://`` is accepted."""
    url = config_str(config, name)
    parts = urlsplit(url)
    if parts.scheme != "https" or not parts.hostname:
        raise ValueError(f"'{name}' must be an https:// URL")
    if parts.username or parts.password:
        raise ValueError(f"'{name}' must not carry credentials; use the token field")
    return url, parts.hostname, parts.port or 443


async def client_ssl_context(ctx: AuditSinkContext) -> ssl.SSLContext:
    return await ctx.services.ssl_context(
        client_cert_ref=ctx.services.validate_secret_ref(
            ctx.config.get("client_cert_ref"), field_name="client_cert_ref"
        ),
        client_key_ref=ctx.services.validate_secret_ref(
            ctx.config.get("client_key_ref"), field_name="client_key_ref"
        ),
    )


def retry_after_seconds(value: str | None, *, now: datetime | None = None) -> float | None:
    """A ``Retry-After`` header as seconds: delta seconds or an HTTP date."""
    if not value:
        return None
    value = value.strip()
    try:
        seconds = float(value)
    except ValueError:
        try:
            when = email.utils.parsedate_to_datetime(value)
        except (TypeError, ValueError):
            return None
        if when.tzinfo is None:
            when = when.replace(tzinfo=UTC)
        seconds = (when - (now or datetime.now(UTC))).total_seconds()
    if not math.isfinite(seconds):
        return None
    return max(0.0, min(seconds, 3600.0))


def short(text: str) -> str:
    text = " ".join(text.split())
    return text if len(text) <= MAX_DETAIL_CHARS else text[: MAX_DETAIL_CHARS - 1] + "…"


def _chain(exc: BaseException) -> Iterator[BaseException]:
    """``exc`` and the exceptions behind it (``__cause__``, else ``__context__``)."""
    seen: set[int] = set()
    current: BaseException | None = exc
    while current is not None and id(current) not in seen:
        seen.add(id(current))
        yield current
        current = current.__cause__ or current.__context__


_TLS_WAITING = (ssl.SSLWantReadError, ssl.SSLWantWriteError)
_TLS_HUNG_UP = (ssl.SSLEOFError, ssl.SSLZeroReturnError)


def connection_error(exc: BaseException, where: str) -> Exception:
    """A delivery error for a failed connection: refusals and TLS problems are permanent.

    HTTPX and asyncio wrap the error that matters (``httpx.ConnectError``
    around ``httpcore.ConnectError`` around ``ssl.SSLCertVerificationError``),
    so the whole chain is searched, most specific kind first.

    Not every ``ssl.SSLError`` is a TLS problem. A TLS connection waits for
    its peer by raising ``SSLWantReadError``, so a plain timeout has one in its
    chain, and a peer that hangs up shows as ``SSLEOFError``. Both are worth a
    retry.
    """
    raised = list(_chain(exc))
    hung_up = any(isinstance(item, _TLS_HUNG_UP) for item in raised)
    chain = [item for item in raised if not isinstance(item, _TLS_WAITING + _TLS_HUNG_UP)]

    def first(kind: type[BaseException]) -> Any:
        return next((item for item in chain if isinstance(item, kind)), None)

    if (found := first(PermissionError)) is not None:
        return PermanentDeliveryError(f"{where}: {found}")
    if (found := first(ssl.SSLCertVerificationError)) is not None:
        return PermanentDeliveryError(
            f"{where}: TLS certificate not trusted: {found.verify_message}"
        )
    if (found := first(ssl.SSLError)) is not None:
        return PermanentDeliveryError(f"{where}: TLS failed: {found.reason or found}")
    if first(TimeoutError) is not None or first(httpx.TimeoutException) is not None:
        return RetryableDeliveryError(f"{where}: timed out")
    if hung_up:
        return RetryableDeliveryError(f"{where}: the receiver closed the TLS connection")
    if (found := first(OSError)) is not None:
        return RetryableDeliveryError(f"{where}: {found.strerror or type(found).__name__}")
    return RetryableDeliveryError(f"{where}: {type(exc).__name__}")


async def destination(ctx: AuditSinkContext, host: str, port: int, where: str) -> list[str]:
    """The addresses the platform vetted for ``host``; connect only to these."""
    try:
        addresses = await ctx.services.resolve_destination(host, port)
    except Exception as exc:
        raise connection_error(exc, where) from exc
    if not addresses:
        raise RetryableDeliveryError(f"{where}: {host} has no address")
    return list(addresses)


def response_detail(response: httpx.Response) -> str:
    """What an error may say about a refused request: the status and an error code.

    A receiver's error text can quote the request (Elasticsearch, for one,
    shows the value of a field it could not parse), and a delivery error must
    never carry event content. So only a short code is kept: Elasticsearch's
    ``error.type``, Splunk's numeric ``code`` or an OTLP ``code``.
    """
    detail = status_text(response.status_code)
    try:
        payload = response.json()
    except ValueError:
        return detail
    if not isinstance(payload, dict):
        return detail
    error = payload.get("error")
    code = error.get("type") if isinstance(error, dict) else payload.get("code")
    safe = error_code(code)
    return f"{detail} ({safe})" if safe else detail


def status_text(status: int) -> str:
    """``HTTP 503 Service Unavailable``: the standard phrase, never the receiver's own."""
    try:
        return f"HTTP {status} {http.HTTPStatus(status).phrase}"
    except ValueError:
        return f"HTTP {status}"


def error_code(value: object) -> str | None:
    """``value`` when it is a short code (letters, digits, ``_.:-``), else ``None``."""
    if isinstance(value, int) and not isinstance(value, bool):
        value = str(value)
    if isinstance(value, str) and _ERROR_CODE.match(value):
        return value
    return None


async def pinned_request(
    client: httpx.AsyncClient,
    method: str,
    url: str,
    *,
    host: str,
    addresses: list[str],
    headers: dict[str, str],
    content: bytes | None = None,
) -> httpx.Response:
    """Send to the first of ``addresses`` that accepts a connection.

    The URL's host is swapped for the vetted address, so nothing resolves the
    name again; SNI, the certificate check and the ``Host`` header still use
    the name. A refused or timed-out connection moves on to the next address.
    """
    target = httpx.URL(url)
    headers = {**headers, "Host": target.netloc.decode("ascii")}
    last: httpx.ConnectError | httpx.ConnectTimeout | None = None
    for address in addresses:
        try:
            return await client.request(
                method,
                target.copy_with(host=address),
                headers=headers,
                content=content,
                extensions={"sni_hostname": host},
            )
        except (httpx.ConnectError, httpx.ConnectTimeout) as exc:
            # Nothing was sent yet, so another address is safe to try. A read or
            # write timeout is not caught: the request may have arrived.
            if isinstance(connection_error(exc, ""), PermanentDeliveryError):
                raise  # a TLS refusal: another address of the same name will not help
            last = exc
    assert last is not None
    raise last

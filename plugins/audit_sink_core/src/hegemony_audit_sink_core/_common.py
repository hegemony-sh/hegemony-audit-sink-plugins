# SPDX-FileCopyrightText: 2026 Rexonix s.r.o.
# SPDX-FileContributor: Jakub Trávník <jakub.travnik@gmail.com>
#
# SPDX-License-Identifier: AGPL-3.0-or-later

"""Pieces the core sinks share: config schema fragments and error mapping."""

from __future__ import annotations

import email.utils
import math
import ssl
from datetime import UTC, datetime
from typing import Any
from urllib.parse import urlsplit

from hegemony_audit_sink_sdk import (
    AuditSinkContext,
    PermanentDeliveryError,
    RetryableDeliveryError,
)

#: Longest response text quoted in an error.
MAX_DETAIL_CHARS = 300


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


def connection_error(exc: BaseException, where: str) -> Exception:
    """A delivery error for a failed connection: certificate problems are permanent."""
    if isinstance(exc, PermissionError):
        return PermanentDeliveryError(f"{where}: {exc}")
    if isinstance(exc, ssl.SSLCertVerificationError):
        return PermanentDeliveryError(f"{where}: TLS certificate not trusted: {exc.verify_message}")
    if isinstance(exc, ssl.SSLError):
        return PermanentDeliveryError(f"{where}: TLS failed: {exc.reason or exc}")
    if isinstance(exc, TimeoutError):
        return RetryableDeliveryError(f"{where}: timed out")
    if isinstance(exc, OSError):
        reason = exc.strerror or type(exc).__name__
        return RetryableDeliveryError(f"{where}: {reason}")
    return RetryableDeliveryError(f"{where}: {type(exc).__name__}")

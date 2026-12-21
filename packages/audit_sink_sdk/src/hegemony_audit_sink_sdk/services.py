# SPDX-FileCopyrightText: 2026 Rexonix s.r.o.
# SPDX-FileContributor: Jakub Trávník <jakub.travnik@gmail.com>
#
# SPDX-License-Identifier: AGPL-3.0-or-later

"""Platform services injected into a sink at send time.

A sink never imports the platform's secret backends, trusted CA store or
outbound address checks. The platform passes an :class:`AuditSinkContext` to
every call; the sink uses its :class:`AuditSinkServices` for anything that
needs a secret, a TLS context or permission to connect.
"""

from __future__ import annotations

import ssl
from dataclasses import dataclass
from typing import Any, Protocol, runtime_checkable


@runtime_checkable
class AuditSinkServices(Protocol):
    """Capabilities the platform lends a sink."""

    async def resolve_secret_ref(self, ref: str | None, *, source: str) -> str | None:
        """Resolve a secret reference to its value; ``None`` in, ``None`` out.

        ``source`` names the caller for the platform's audit and logs, for
        example ``"audit_sink.syslog"``. Never log or return the value.
        """

    def validate_secret_ref(
        self, ref: Any, *, field_name: str, required: bool = False
    ) -> str | None:
        """Check that ``ref`` is a secret reference, not a raw value; return it normalised.

        Raises when ``required`` and missing, or when a literal credential is
        given. Pure: no resolution and no I/O.
        """

    async def ssl_context(
        self,
        *,
        client_cert_ref: str | None = None,
        client_key_ref: str | None = None,
    ) -> ssl.SSLContext:
        """A client TLS context: certificate and hostname checks on, TLS 1.2 at least.

        It trusts the system store plus the platform's Trusted CAs. A client
        certificate and key, given as secret references, enable mutual TLS.
        """

    async def resolve_destination(self, host: str, port: int) -> list[str]:
        """The addresses of ``host`` the sink may connect to, as IP address strings.

        Call it before every new connection and connect to one of the returned
        addresses, never to ``host`` again: a second lookup could answer an
        address the platform did not check. Keep ``host`` for TLS (SNI and the
        certificate's name) and for an HTTP ``Host`` header.

        Raises ``PermissionError`` when the platform does not allow connecting
        there (loopback, link-local and cloud metadata addresses, unless an
        administrator allowed them): a configuration problem. Raises
        ``OSError`` when the name does not resolve: that may pass.
        """

    def check_destination(self, host: str, port: int) -> None:
        """Raise ``PermissionError`` when the platform does not allow connecting there.

        Deprecated: use :meth:`resolve_destination`. This check resolves the
        name with a blocking call, and the sink then resolves it again to
        connect, so the answer it checked may not be the one used.
        """


@dataclass(frozen=True, slots=True)
class AuditSinkContext:
    """Everything a sink needs for one call.

    ``config`` is the sink's validated configuration (secret references in it
    are still references). ``sink_id`` names the configured sink and
    ``instance_id`` the Hegemony installation, for headers and log lines.
    """

    sink_id: str
    instance_id: str
    config: dict[str, Any]
    services: AuditSinkServices

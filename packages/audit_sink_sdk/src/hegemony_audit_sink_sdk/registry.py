# SPDX-FileCopyrightText: 2026 Rexonix s.r.o.
# SPDX-FileContributor: Jakub Trávník <jakub.travnik@gmail.com>
#
# SPDX-License-Identifier: AGPL-3.0-or-later

"""The registry contract a plugin's ``register(registry)`` callable receives.

The platform supplies an object satisfying :class:`AuditSinkPluginRegistry`.
Plugins program against this Protocol only.

Two registration shapes, as in the notification SDK:

- :meth:`AuditSinkPluginRegistry.register_sink_type` adds a transport with its
  own ``send_batch`` coroutine (syslog, HTTPS, OTLP).
- :meth:`AuditSinkPluginRegistry.register_preset` adds a friendly sink type over
  an existing one (Splunk HEC or Elastic over HTTPS). Its ``build_config`` is
  pure: it rewrites the friendly fields into the base type's configuration and
  passes secret references through untouched.
"""

from __future__ import annotations

from collections.abc import Awaitable, Callable, Collection
from typing import Any, Protocol, runtime_checkable

from .events import AuditEventBatch, BatchAck
from .services import AuditSinkContext

#: Deliver one batch: ``ack = await send_batch(ctx, batch)``. Return the
#: receiver's confirmation, or raise a ``DeliveryError``.
SendBatchFn = Callable[[AuditSinkContext, AuditEventBatch], Awaitable[BatchAck]]

#: Check reachability and credentials without delivering an event; raise on failure.
CheckFn = Callable[[AuditSinkContext], Awaitable[None]]

#: Rewrite a preset's configuration into its base sink type's. Pure and synchronous.
BuildConfigFn = Callable[[dict[str, Any]], dict[str, Any]]


@runtime_checkable
class AuditSinkPluginRegistry(Protocol):
    """Registration surface passed to ``register(registry)`` plugin callables."""

    #: The platform's ABI version (see ``SDK_ABI_VERSION``).
    api_version: int

    def register_sink_type(
        self,
        *,
        sink_type: str,
        display_name: str,
        description: str,
        formats: Collection[str],
        send_batch: SendBatchFn,
        check: CheckFn | None = None,
        config_schema: dict[str, Any] | None = None,
        max_batch_events: int = 500,
        max_batch_bytes: int = 1_000_000,
    ) -> None:
        """Register a sink type with its own transport.

        ``formats`` lists the :class:`~hegemony_audit_sink_sdk.EventFormat`
        values the transport can carry. The platform never sends a batch with
        more than ``max_batch_events`` events or ``max_batch_bytes`` of bodies,
        except a single event larger than that limit, which it sends alone.
        """

    def register_preset(
        self,
        *,
        sink_type: str,
        display_name: str,
        description: str,
        base_sink_type: str,
        build_config: BuildConfigFn,
        config_schema: dict[str, Any] | None = None,
    ) -> None:
        """Register a friendly sink type that rewrites its configuration onto a base type."""

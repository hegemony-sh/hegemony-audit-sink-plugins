# SPDX-FileCopyrightText: 2026 Rexonix s.r.o.
# SPDX-FileContributor: Jakub Trávník <jakub.travnik@gmail.com>
#
# SPDX-License-Identifier: AGPL-3.0-or-later

"""Public SDK for Hegemony audit sink plugins.

No dependencies outside the standard library. A plugin wheel depends on this
package only, never on Hegemony itself, and exposes a ``register(registry)``
callable under the ``hegemony.audit_sinks`` entry-point group.
"""

from __future__ import annotations

from ._version import SDK_ABI_VERSION, __version__
from .errors import DeliveryError, PermanentDeliveryError, RetryableDeliveryError
from .events import AuditEvent, AuditEventBatch, BatchAck, EventFormat, Severity
from .registry import AuditSinkPluginRegistry, BuildConfigFn, CheckFn, SendBatchFn
from .services import AuditSinkContext, AuditSinkServices

#: The entry-point group audit sink plugins register under.
AUDIT_SINK_PLUGIN_ENTRY_POINT_GROUP = "hegemony.audit_sinks"

__all__ = [
    "AUDIT_SINK_PLUGIN_ENTRY_POINT_GROUP",
    "SDK_ABI_VERSION",
    "AuditEvent",
    "AuditEventBatch",
    "AuditSinkContext",
    "AuditSinkPluginRegistry",
    "AuditSinkServices",
    "BatchAck",
    "BuildConfigFn",
    "CheckFn",
    "DeliveryError",
    "EventFormat",
    "PermanentDeliveryError",
    "RetryableDeliveryError",
    "SendBatchFn",
    "Severity",
    "__version__",
]

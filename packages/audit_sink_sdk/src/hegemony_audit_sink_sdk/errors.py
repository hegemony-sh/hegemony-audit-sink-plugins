# SPDX-FileCopyrightText: 2026 Rexonix s.r.o.
# SPDX-FileContributor: Jakub Trávník <jakub.travnik@gmail.com>
#
# SPDX-License-Identifier: AGPL-3.0-or-later

"""How a sink reports that a batch was not delivered.

A sink raises one of these two errors; the platform decides what happens next.
Neither drops an event: the platform keeps every undelivered event until the
sink accepts it or an administrator changes the sink. Any other exception is
treated as :class:`RetryableDeliveryError`.

Messages must not contain secrets, tokens, resolved credentials or event
bodies: the platform shows them to administrators and writes them to its log.
"""

from __future__ import annotations

import math


class DeliveryError(Exception):
    """Base class of the errors a sink raises for an undelivered batch."""

    def __init__(self, message: str, *, accepted: int = 0) -> None:
        if accepted < 0:
            raise ValueError("accepted must not be negative")
        super().__init__(message)
        #: Events the receiver accepted from the start of the batch before it failed.
        self.accepted = accepted


class RetryableDeliveryError(DeliveryError):
    """The receiver may accept the batch later: a timeout, a 5xx, a 429, a reset.

    ``retry_after`` is the delay in seconds the receiver asked for, if it named
    one; the platform waits at least that long.
    """

    def __init__(
        self, message: str, *, accepted: int = 0, retry_after: float | None = None
    ) -> None:
        if retry_after is not None and not (math.isfinite(retry_after) and retry_after >= 0):
            raise ValueError("retry_after must be a finite, non-negative number of seconds")
        super().__init__(message, accepted=accepted)
        self.retry_after = retry_after


class PermanentDeliveryError(DeliveryError):
    """Sending the same batch again will not help until the configuration changes.

    For example: credentials refused, TLS certificate not trusted, endpoint not
    found, or the receiver rejected the format. The platform marks the sink as
    failing, alerts administrators and keeps the events.
    """

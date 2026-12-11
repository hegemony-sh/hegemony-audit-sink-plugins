# SPDX-FileCopyrightText: 2026 Rexonix s.r.o.
# SPDX-FileContributor: Jakub Trávník <jakub.travnik@gmail.com>
#
# SPDX-License-Identifier: AGPL-3.0-or-later

"""What a sink receives: audit events the platform has already formatted.

The platform owns everything that must hold whatever the plugin does: the order
of the audit journal, the queue, retries, redaction, data minimisation and the
event format. A sink is only the transport. It gets a batch of events, each
already serialised in the format the sink's configuration chose, and reports how
many of them, counted from the start of the batch, the receiver accepted.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from datetime import datetime
from enum import IntEnum


class EventFormat:
    """Names of the event formats the platform can serialise an event in.

    A sink type lists the formats it can carry (``formats`` at registration);
    the sink's configuration picks one of them. The platform does the
    serialising, so every sink of a format sends byte-identical bodies.
    """

    #: Hegemony's own versioned JSON schema (one JSON object per event).
    HEGEMONY_JSON = "hegemony.v1"
    #: The Hegemony JSON event inside a CloudEvents 1.0 structured-mode envelope.
    CLOUDEVENTS_JSON = "cloudevents.v1"
    #: Open Cybersecurity Schema Framework (OCSF) JSON.
    OCSF_JSON = "ocsf"
    #: Elastic Common Schema (ECS) JSON.
    ECS_JSON = "ecs"
    #: ArcSight Common Event Format (CEF) text line, for syslog receivers.
    CEF = "cef"

    ALL: frozenset[str] = frozenset({HEGEMONY_JSON, CLOUDEVENTS_JSON, OCSF_JSON, ECS_JSON, CEF})


class Severity(IntEnum):
    """RFC 5424 syslog severity, derived by the platform from the entry's outcome."""

    EMERGENCY = 0
    ALERT = 1
    CRITICAL = 2
    ERROR = 3
    WARNING = 4
    NOTICE = 5
    INFORMATIONAL = 6
    DEBUG = 7


_EVENT_TYPE = re.compile(r"^[a-z][a-z0-9_]*\.[a-z][a-z0-9_]*$")


@dataclass(frozen=True, slots=True)
class AuditEvent:
    """One audit entry, formatted for delivery.

    ``id`` is the audit entry's id and stays the same on every delivery attempt,
    so a receiver can drop duplicates by it (delivery is at least once).
    ``seq`` is the entry's position in the audit journal: it rises by exactly
    one from event to event, so a receiver can spot a gap. ``body`` is the
    serialised event and the only part a sink should send as the event itself;
    the other fields are for routing, framing and headers.
    """

    id: str
    seq: int
    time: datetime
    event_type: str
    severity: Severity
    body: bytes

    def __post_init__(self) -> None:
        if not self.id:
            raise ValueError("id must not be empty")
        if self.seq < 1:
            raise ValueError("seq starts at 1")
        if self.time.tzinfo is None or self.time.utcoffset() is None:
            raise ValueError("time must be timezone-aware")
        if not _EVENT_TYPE.fullmatch(self.event_type):
            raise ValueError(f"event_type must be '<namespace>.<event>': {self.event_type!r}")
        if not self.body:
            raise ValueError("body must not be empty")


@dataclass(frozen=True, slots=True)
class AuditEventBatch:
    """Events to deliver in one call, in journal order, with no gaps.

    ``content_type`` is the media type of each event's ``body`` (for example
    ``application/json``); ``format`` is one of :class:`EventFormat`.
    """

    events: tuple[AuditEvent, ...]
    format: str
    content_type: str

    def __post_init__(self) -> None:
        if not self.events:
            raise ValueError("a batch holds at least one event")
        if self.format not in EventFormat.ALL:
            raise ValueError(f"unknown event format: {self.format!r}")
        for previous, current in zip(self.events, self.events[1:], strict=False):
            if current.seq != previous.seq + 1:
                raise ValueError(
                    f"events must be consecutive: seq {current.seq} follows {previous.seq}"
                )

    @property
    def first_seq(self) -> int:
        """The journal position of the first event."""
        return self.events[0].seq

    @property
    def last_seq(self) -> int:
        """The journal position of the last event."""
        return self.events[-1].seq


@dataclass(frozen=True, slots=True)
class BatchAck:
    """How many events the receiver accepted, counted from the start of the batch.

    ``accepted == len(batch.events)`` is full delivery. A smaller number is a
    partial delivery: the platform records those events as delivered and sends
    the rest again, so order is kept. Report only what the receiver confirmed.
    """

    accepted: int

    def __post_init__(self) -> None:
        if self.accepted < 0:
            raise ValueError("accepted must not be negative")

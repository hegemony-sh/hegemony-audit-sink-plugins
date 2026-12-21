# SPDX-FileCopyrightText: 2026 Rexonix s.r.o.
# SPDX-FileContributor: Jakub Trávník <jakub.travnik@gmail.com>
#
# SPDX-License-Identifier: AGPL-3.0-or-later

"""Contract tests for the audit sink SDK."""

from __future__ import annotations

import ssl
import subprocess
import sys
from datetime import UTC, datetime
from typing import Any

import pytest

import hegemony_audit_sink_sdk as sdk

NOW = datetime(2026, 12, 11, 12, 0, tzinfo=UTC)


def _event(position: int, **overrides: Any) -> sdk.AuditEvent:
    fields: dict[str, Any] = {
        "id": f"00000000-0000-0000-0000-{position:012d}",
        "seq": position,
        "time": NOW,
        "event_type": "entity.updated",
        "severity": sdk.Severity.INFORMATIONAL,
        "body": b'{"event_type":"entity.updated"}',
    }
    fields.update(overrides)
    return sdk.AuditEvent(**fields)


def _batch(*seqs: int) -> sdk.AuditEventBatch:
    return sdk.AuditEventBatch(
        events=tuple(_event(seq) for seq in seqs),
        format=sdk.EventFormat.HEGEMONY_JSON,
        content_type="application/json",
    )


def test_public_surface_is_exported():
    assert sdk.AUDIT_SINK_PLUGIN_ENTRY_POINT_GROUP == "hegemony.audit_sinks"
    assert isinstance(sdk.SDK_ABI_VERSION, int)
    for name in sdk.__all__:
        assert hasattr(sdk, name), name


def test_release_line_is_0x():
    assert sdk.__version__.startswith("0.")


def test_severity_matches_rfc5424():
    assert [member.value for member in sdk.Severity] == list(range(8))
    assert sdk.Severity.WARNING == 4


@pytest.mark.parametrize(
    ("overrides", "message"),
    [
        ({"id": ""}, "id"),
        ({"seq": 0}, "seq"),
        ({"time": datetime(2026, 12, 11, 12, 0)}, "timezone"),
        ({"event_type": "updated"}, "event_type"),
        ({"event_type": "Entity.Updated"}, "event_type"),
        ({"body": b""}, "body"),
    ],
)
def test_event_rejects_invalid_fields(overrides, message):
    with pytest.raises(ValueError, match=message):
        _event(1, **overrides)


def test_batch_holds_consecutive_events():
    batch = _batch(7, 8, 9)
    assert (batch.first_seq, batch.last_seq) == (7, 9)


@pytest.mark.parametrize("seqs", [(1, 3), (2, 1), (4, 4)])
def test_batch_rejects_gaps_and_reordering(seqs):
    with pytest.raises(ValueError, match="consecutive"):
        _batch(*seqs)


def test_batch_rejects_empty_and_unknown_format():
    with pytest.raises(ValueError, match="at least one"):
        sdk.AuditEventBatch(events=(), format=sdk.EventFormat.CEF, content_type="text/plain")
    with pytest.raises(ValueError, match="format"):
        sdk.AuditEventBatch(events=(_event(1),), format="xml", content_type="text/xml")


def test_ack_and_errors_refuse_negative_counts():
    with pytest.raises(ValueError):
        sdk.BatchAck(accepted=-1)
    with pytest.raises(ValueError):
        sdk.PermanentDeliveryError("refused", accepted=-1)
    for delay in (-1.0, float("nan"), float("inf")):
        with pytest.raises(ValueError, match="finite"):
            sdk.RetryableDeliveryError("busy", retry_after=delay)


def test_error_classes_carry_partial_progress():
    error = sdk.RetryableDeliveryError("429 from receiver", accepted=2, retry_after=30.0)
    assert isinstance(error, sdk.DeliveryError)
    assert (error.accepted, error.retry_after) == (2, 30.0)
    assert issubclass(sdk.PermanentDeliveryError, sdk.DeliveryError)
    assert not issubclass(sdk.PermanentDeliveryError, sdk.RetryableDeliveryError)


class _Services:
    async def resolve_secret_ref(self, ref, *, source):
        return None

    def validate_secret_ref(self, ref, *, field_name, required=False):
        return ref

    async def ssl_context(self, *, client_cert_ref=None, client_key_ref=None):
        return ssl.create_default_context()

    def check_destination(self, host, port):
        return None

    async def resolve_destination(self, host, port):
        return ["192.0.2.10"]


class _Registry:
    api_version = sdk.SDK_ABI_VERSION

    def __init__(self) -> None:
        self.sink_types: dict[str, dict[str, Any]] = {}

    def register_sink_type(self, **kwargs):
        self.sink_types[kwargs["sink_type"]] = kwargs

    def register_preset(self, **kwargs):
        return None


def test_protocols_are_runtime_checkable():
    assert isinstance(_Services(), sdk.AuditSinkServices)
    assert isinstance(_Registry(), sdk.AuditSinkPluginRegistry)


async def test_a_sink_written_against_the_contract_round_trips():
    """A minimal sink: accepts the first two events of any batch."""
    sent: list[int] = []

    async def send_batch(ctx: sdk.AuditSinkContext, batch: sdk.AuditEventBatch) -> sdk.BatchAck:
        assert await ctx.services.resolve_destination("collector.example.com", 6514)
        sent.extend(event.seq for event in batch.events[:2])
        return sdk.BatchAck(accepted=min(2, len(batch.events)))

    registry = _Registry()
    registry.register_sink_type(
        sink_type="example",
        display_name="Example",
        description="Test sink",
        formats={sdk.EventFormat.HEGEMONY_JSON},
        send_batch=send_batch,
    )
    ctx = sdk.AuditSinkContext(
        sink_id="sink-1", instance_id="instance-1", config={}, services=_Services()
    )
    ack = await registry.sink_types["example"]["send_batch"](ctx, _batch(1, 2, 3))
    assert ack == sdk.BatchAck(accepted=2)
    assert sent == [1, 2]


def test_sdk_imports_nothing_heavy():
    """Importing the SDK must not pull FastAPI, SQLAlchemy, Temporal or the platform."""
    code = (
        "import sys, hegemony_audit_sink_sdk\n"
        "heavy = {'fastapi', 'sqlalchemy', 'temporalio', 'pydantic', 'apps', 'packages'}\n"
        "leaked = heavy & set(sys.modules)\n"
        "assert not leaked, leaked\n"
    )
    result = subprocess.run([sys.executable, "-c", code], capture_output=True, text=True)
    assert result.returncode == 0, result.stderr


def test_packages_are_marked_typed():
    """PEP 561: without the marker, type checkers treat the contract as untyped."""
    from pathlib import Path

    import hegemony_audit_sink_core

    for module in (sdk, hegemony_audit_sink_core):
        assert (Path(module.__file__).parent / "py.typed").is_file(), module.__name__

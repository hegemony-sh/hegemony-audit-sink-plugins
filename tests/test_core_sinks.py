# SPDX-FileCopyrightText: 2026 Rexonix s.r.o.
# SPDX-FileContributor: Jakub Trávník <jakub.travnik@gmail.com>
#
# SPDX-License-Identifier: AGPL-3.0-or-later

"""Tests for the core sinks package while it registers no sink types yet."""

from __future__ import annotations

from importlib.metadata import entry_points

import hegemony_audit_sink_core as core
import hegemony_audit_sink_sdk as sdk


class _RecordingRegistry:
    api_version = sdk.SDK_ABI_VERSION

    def __init__(self) -> None:
        self.calls: list[str] = []

    def register_sink_type(self, **kwargs):
        self.calls.append(kwargs["sink_type"])

    def register_preset(self, **kwargs):
        self.calls.append(kwargs["sink_type"])


def test_entry_point_is_declared():
    names = {entry.name: entry.value for entry in entry_points(group="hegemony.audit_sinks")}
    assert names.get("core_sinks") == "hegemony_audit_sink_core:register"


def test_register_accepts_the_registry_and_registers_nothing_yet():
    registry = _RecordingRegistry()
    core.register(registry)
    assert registry.calls == []

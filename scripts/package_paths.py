# SPDX-FileCopyrightText: 2025-2026 Rexonix s.r.o.
# SPDX-FileContributor: Jakub Trávník <jakub.travnik@gmail.com>
#
# SPDX-License-Identifier: AGPL-3.0-or-later

from __future__ import annotations

from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]

PACKAGE_DIRS = (
    ROOT / "packages" / "audit_sink_sdk",
    ROOT / "plugins" / "audit_sink_core",
)

PLUGIN_DIRS = PACKAGE_DIRS[1:]
SDK_VERSION_FILE = (
    ROOT / "packages" / "audit_sink_sdk" / "src" / "hegemony_audit_sink_sdk" / "_version.py"
)

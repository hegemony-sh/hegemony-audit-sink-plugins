# SPDX-FileCopyrightText: 2026 Rexonix s.r.o.
# SPDX-FileContributor: Jakub Trávník <jakub.travnik@gmail.com>
#
# SPDX-License-Identifier: AGPL-3.0-or-later

"""SDK version and ABI marker.

``SDK_ABI_VERSION`` is bumped only when the plugin-facing contract changes
incompatibly. The platform compares it with the version it was built for and
refuses plugins written for another ABI. While the release line is 0.x, such a
change ships as a new minor release.
"""

from __future__ import annotations

__version__ = "0.2.0"
#: 2: ``AuditSinkServices.resolve_destination``, which sinks now rely on.
SDK_ABI_VERSION = 2

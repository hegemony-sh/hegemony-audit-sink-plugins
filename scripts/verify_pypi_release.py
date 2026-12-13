# SPDX-FileCopyrightText: 2026 Rexonix s.r.o.
# SPDX-FileContributor: Jakub Trávník <jakub.travnik@gmail.com>
#
# SPDX-License-Identifier: AGPL-3.0-or-later

"""Check that PyPI serves exactly the files a release published.

    verify_pypi_release.py SHA256SUMS

For every wheel and sdist SHA256SUMS lists, PyPI's JSON API must list the
file under its project and version with the same sha256. PyPI's API can lag
an upload by a little, so a file not listed yet is asked for again, at most
``--attempts`` times. A file with no PEP 740 provenance on PyPI is a warning:
a file uploaded by hand has none, and a re-run that skips files already on
PyPI cannot add it.

Standard library only; PyPI needs no token. Exit 1 when a file is missing
or differs.
"""

from __future__ import annotations

import argparse
import json
import re
import sys
import time
import urllib.error
import urllib.request
from collections.abc import Callable
from pathlib import Path

PYPI = "https://pypi.org"
DIGEST = re.compile(r"^[0-9a-f]{64}$")

# url -> body, or None for a 404.
Fetch = Callable[[str], bytes | None]


def fetch(url: str) -> bytes | None:
    request = urllib.request.Request(url, headers={"Accept": "application/json"})  # noqa: S310
    try:
        with urllib.request.urlopen(request, timeout=30) as response:  # noqa: S310 - https only
            return response.read()
    except urllib.error.HTTPError as error:
        if error.code == 404:
            return None
        raise


def released_files(sums: str) -> dict[str, str]:
    """filename -> sha256 for the wheels and sdists in a SHA256SUMS file."""
    files = {}
    for line in sums.splitlines():
        parts = line.split()
        if len(parts) == 2 and DIGEST.match(parts[0]):
            name = parts[1].lstrip("*")
            if name.endswith((".whl", ".tar.gz")):
                files[name] = parts[0]
    return files


def project_and_version(filename: str) -> tuple[str, str]:
    """hegemony_audit_sink_core-0.1.0-py3-none-any.whl -> (hegemony-audit-sink-core, 0.1.0)."""
    if filename.endswith(".whl"):
        name, version = filename.split("-")[:2]
    else:
        name, version = filename.removesuffix(".tar.gz").rsplit("-", 1)
    return re.sub(r"[-_.]+", "-", name).lower(), version


def verify(
    files: dict[str, str],
    get: Fetch = fetch,
    attempts: int = 6,
    delay: float = 10,
    sleep: Callable[[float], None] = time.sleep,
) -> tuple[list[str], list[str]]:
    """(errors, warnings) for the files against what PyPI serves."""
    errors: list[str] = []
    warnings: list[str] = []
    for filename, digest in sorted(files.items()):
        project, version = project_and_version(filename)
        served = None
        for attempt in range(attempts):
            if attempt:
                sleep(delay)
            body = get(f"{PYPI}/pypi/{project}/{version}/json")
            listed = {
                item.get("filename"): item.get("digests", {}).get("sha256")
                for item in (json.loads(body).get("urls", []) if body else [])
            }
            if filename in listed:
                served = listed[filename]
                break
        if served is None:
            errors.append(f"{filename}: not on PyPI under {project} {version}")
        elif served != digest:
            errors.append(f"{filename}: PyPI's sha256 {served} is not the release's {digest}")
        elif get(f"{PYPI}/integrity/{project}/{version}/{filename}/provenance") is None:
            warnings.append(f"{filename}: on PyPI with no PEP 740 provenance")
    return errors, warnings


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Check PyPI serves a release's files.")
    parser.add_argument("sums", type=Path, help="the release's SHA256SUMS")
    parser.add_argument("--attempts", type=int, default=6)
    parser.add_argument("--delay", type=float, default=10)
    args = parser.parse_args(argv)
    files = released_files(args.sums.read_text(encoding="utf-8"))
    if not files:
        print(f"::error::{args.sums} lists no wheels or sdists")
        return 1
    errors, warnings = verify(files, attempts=args.attempts, delay=args.delay)
    for warning in warnings:
        print(f"::warning::{warning}")
    for error in errors:
        print(f"::error::{error}")
    if not errors:
        print(f"PyPI serves all {len(files)} files with the release's sha256")
    return 1 if errors else 0


if __name__ == "__main__":
    sys.exit(main())

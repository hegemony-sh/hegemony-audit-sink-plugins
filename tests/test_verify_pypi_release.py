# SPDX-FileCopyrightText: 2026 Rexonix s.r.o.
# SPDX-FileContributor: Jakub Trávník <jakub.travnik@gmail.com>
#
# SPDX-License-Identifier: AGPL-3.0-or-later

"""scripts/verify_pypi_release.py against canned PyPI answers: no network."""

from __future__ import annotations

import importlib.util
import json
import sys
from pathlib import Path
from types import ModuleType

SCRIPTS = Path(__file__).resolve().parents[1] / "scripts"
WHEEL = "hegemony_audit_sink_core-0.1.0-py3-none-any.whl"
SDIST = "hegemony_audit_sink_core-0.1.0.tar.gz"
JSON_URL = "https://pypi.org/pypi/hegemony-audit-sink-core/0.1.0/json"


def _load() -> ModuleType:
    spec = importlib.util.spec_from_file_location(
        "verify_pypi_release", SCRIPTS / "verify_pypi_release.py"
    )
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    sys.modules["verify_pypi_release"] = module
    spec.loader.exec_module(module)
    return module


vpr = _load()


def _pypi(files: dict[str, str]) -> bytes:
    return json.dumps(
        {"urls": [{"filename": name, "digests": {"sha256": sha}} for name, sha in files.items()]}
    ).encode()


def _provenance(filename: str) -> str:
    return f"https://pypi.org/integrity/hegemony-audit-sink-core/0.1.0/{filename}/provenance"


def test_released_files_are_the_wheels_and_sdists_in_sha256sums() -> None:
    sums = f"{'a' * 64}  {WHEEL}\n{'b' * 64} *{SDIST}\n{'c' * 64}  README.md\nnot a line\n"
    assert vpr.released_files(sums) == {WHEEL: "a" * 64, SDIST: "b" * 64}


def test_project_and_version_come_from_the_file_name() -> None:
    assert vpr.project_and_version(WHEEL) == ("hegemony-audit-sink-core", "0.1.0")
    assert vpr.project_and_version(SDIST) == ("hegemony-audit-sink-core", "0.1.0")
    assert vpr.project_and_version("Hegemony.Audit_Sink_SDK-1.2.3rc1.tar.gz") == (
        "hegemony-audit-sink-sdk",
        "1.2.3rc1",
    )


def test_matching_files_with_provenance_pass() -> None:
    files = {WHEEL: "a" * 64, SDIST: "b" * 64}
    answers = {
        JSON_URL: _pypi(files),
        _provenance(WHEEL): b"{}",
        _provenance(SDIST): b"{}",
    }
    assert vpr.verify(files, get=answers.get, sleep=lambda _: None) == ([], [])


def test_a_different_digest_is_an_error() -> None:
    files = {WHEEL: "a" * 64}
    answers = {JSON_URL: _pypi({WHEEL: "f" * 64})}
    errors, _ = vpr.verify(files, get=answers.get, sleep=lambda _: None)
    assert errors == [f"{WHEEL}: PyPI's sha256 {'f' * 64} is not the release's {'a' * 64}"]


def test_a_file_pypi_lists_late_is_asked_for_again_a_bounded_number_of_times() -> None:
    files = {WHEEL: "a" * 64}
    calls: list[str] = []
    answers = [None, _pypi({}), _pypi(files)]

    def get(url: str) -> bytes | None:
        calls.append(url)
        return answers.pop(0) if url == JSON_URL else b"{}"

    sleeps: list[float] = []
    assert vpr.verify(files, get=get, attempts=4, delay=5, sleep=sleeps.append) == ([], [])
    assert sleeps == [5, 5]

    calls.clear()
    errors, _ = vpr.verify(
        files, get=lambda url: calls.append(url), attempts=3, sleep=lambda _: None
    )
    assert errors == [f"{WHEEL}: not on PyPI under hegemony-audit-sink-core 0.1.0"]
    assert calls == [JSON_URL] * 3


def test_no_provenance_is_a_warning() -> None:
    files = {WHEEL: "a" * 64}
    answers = {JSON_URL: _pypi(files)}
    assert vpr.verify(files, get=answers.get, sleep=lambda _: None) == (
        [],
        [f"{WHEEL}: on PyPI with no PEP 740 provenance"],
    )

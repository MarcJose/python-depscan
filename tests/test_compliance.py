# SPDX-FileCopyrightText: 2025 Marc Jose <marc@hahn-jose.de>
# SPDX-License-Identifier: MIT

"""Tests for license expressions, detection and policies."""

import csv
import io
import json
import tarfile
import zipfile
from pathlib import Path
from typing import Any

import pytest
import requests

from depscan.models.dependency import Dependency, License, LicenseSource, ProjectType, Scope
from depscan.services import archive_service
from depscan.services.archive_service import ArchiveService
from depscan.services.compliance_service import ComplianceService, collect_packages, write_report
from depscan.services.license_service import LicenseService
from depscan.utils.license_text import detect_licenses
from depscan.utils.logger import Logger
from depscan.utils.spdx import find_category, normalize_name, parse_expression
from depscan.utils.spreadsheet import escape_cells
from depscan.utils.urls import strip_credentials

MIT = """MIT License

Copyright (c) 2020 Someone

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software ...

The above copyright notice and this permission notice shall be included in all copies."""
BSD = (
    "Redistribution and use in source and binary forms ... "
    "Redistributions in binary form must reproduce ..."
)


def package(*names: str, source: LicenseSource = LicenseSource.DECLARED) -> Dependency:
    return Dependency(
        "p", "1", ProjectType.NPM, licenses=[License(name, source=source) for name in names]
    )


@pytest.mark.parametrize(
    "text, valid",
    [
        ("MIT", True),
        ("(MIT OR Apache-2.0) AND ISC", True),
        ("GPL-2.0-only WITH Classpath-exception-2.0", True),
        ("MIT or ISC", True),
        ("", False),
        ("MIT OR", False),
        ("(MIT", False),
        ("MIT ISC", False),
        ("SEE LICENSE IN LICENSE.md", False),
        ("(" * 5000, False),
    ],
)
def test_parse_expression(text: str, valid: bool) -> None:
    assert (parse_expression(text) is not None) == valid


@pytest.mark.parametrize(
    "name, expected",
    [
        ("The Apache Software License, Version 2.0", "Apache-2.0"),
        ("Apache License 2.0", "Apache-2.0"),
        ("The MIT License", "MIT"),
        ("Eclipse Public License - v 2.0", "EPL-2.0"),
        ("BSD", "BSD"),
        ("MIT OR ISC", "MIT OR ISC"),
    ],
)
def test_normalize_name(name: str, expected: str) -> None:
    assert normalize_name(name) == expected


@pytest.mark.parametrize(
    "license_id, expected",
    [
        ("MIT", "permissive"),
        ("LGPL-2.1-or-later", "weak copyleft"),
        ("GPL-3.0-only", "strong copyleft"),
        ("GPL-2.0 WITH Classpath-exception-2.0", "weak copyleft"),
        ("AGPL-3.0", "network copyleft"),
        ("Custom", "unknown"),
    ],
)
def test_categories(license_id: str, expected: str) -> None:
    assert find_category(license_id).value == expected


ALLOWED = ["MIT", "Apache-2.0", "BSD-*"]


@pytest.mark.parametrize(
    "allowed, denied, names, expected",
    [
        (ALLOWED, [], ["MIT"], "allowed"),
        (ALLOWED, [], ["bsd-3-clause"], "allowed"),
        (ALLOWED, [], ["The Apache Software License, Version 2.0"], "allowed"),
        (ALLOWED, [], ["GPL-3.0-only"], "denied"),
        (ALLOWED, [], ["MIT OR GPL-3.0"], "allowed"),
        (ALLOWED, [], ["MIT AND GPL-3.0"], "denied"),
        (ALLOWED, [], ["(MIT OR GPL-3.0) AND Apache-2.0"], "allowed"),
        # The registry does not state whether both apply
        (ALLOWED, [], ["MIT", "GPL-3.0"], "review"),
        (ALLOWED, [], ["Custom"], "review"),
        (ALLOWED, [], ["SEE LICENSE IN x"], "review"),
        (ALLOWED, [], [], "review"),
        ([], ["GPL-*"], ["GPL-2.0+"], "denied"),
        ([], ["GPL-3.0"], ["GPL-3.0-or-later"], "denied"),
        ([], ["GPL-3.0-only"], ["GPL-3.0-or-later"], "allowed"),
        ([], ["GPL-*"], ["LGPL-3.0"], "allowed"),
        ([], ["GPL-*"], ["GPL-2.0 WITH Classpath-exception-2.0"], "denied"),
        ([], ["GPL-*"], ["Custom"], "review"),
        (["Custom"], [], ["Custom"], "allowed"),
        (["GPL-3.0"], ["GPL-*"], ["GPL-3.0"], "denied"),
    ],
)
def test_policy(allowed: list[str], denied: list[str], names: list[str], expected: str) -> None:
    findings = ComplianceService(allowed, denied).check([package(*names)])

    assert [finding.result.value for finding in findings] == [expected]


@pytest.mark.parametrize(
    "source, expected",
    [
        (LicenseSource.DECLARED, "allowed"),
        (LicenseSource.DETECTED, "review"),
        (LicenseSource.OTHER_VERSION, "review"),
        (LicenseSource.INFERRED, "review"),
        (LicenseSource.UNKNOWN, "review"),
    ],
)
def test_uncertain_licenses_need_a_review(source: LicenseSource, expected: str) -> None:
    findings = ComplianceService(["MIT"]).check([package("MIT", source=source)])

    assert findings[0].result.value == expected


@pytest.mark.parametrize(
    "name, expected",
    [
        ("GNU Lesser General Public License", "weak copyleft"),
        ("GNU General Public License", "strong copyleft"),
        ("GNU Affero General Public License", "network copyleft"),
        ("My Own License", "unknown"),
    ],
)
def test_names_without_version(name: str, expected: str) -> None:
    finding = ComplianceService().check([package(name)])[0]

    assert (finding.result.value, finding.category.value) == ("review", expected)
    assert name in finding.reason


def test_control_characters_are_removed() -> None:
    finding = ComplianceService().check([package("x\x1b[2J\nLicense check: 1 allowed")])[0]

    assert (finding.expression + finding.reason).isprintable()


def test_incomplete_packages_need_a_review() -> None:
    known, incomplete = (
        package("MIT"),
        Dependency("q", "1", ProjectType.NPM, licenses=[License("MIT")]),
    )

    findings = ComplianceService(["MIT"]).check([known, incomplete], {incomplete})

    assert [finding.result.value for finding in findings] == ["allowed", "review"]


def test_packages_expanded_below_a_dev_dependency_are_not_missed() -> None:
    def dep(name: str, *nested: Dependency, scope: Scope = Scope.RUNTIME) -> Dependency:
        return Dependency(name, "1", ProjectType.NPM, dependencies=list(nested), scope=scope)

    tree = [dep("tool", dep("shared", dep("deep")), dep("only"), scope=Scope.DEV), dep("shared")]

    assert [p.name for p in collect_packages(tree, include_dev=False)] == ["deep", "shared"]
    assert len(collect_packages(tree, include_dev=True)) == 4


def test_report(tmp_path: Path) -> None:
    write_report(ComplianceService(["MIT"]).check([package("GPL-3.0")]), tmp_path / "r.csv")

    with open(tmp_path / "r.csv", encoding="utf-8", newline="") as f:
        row = next(csv.DictReader(f))
    assert (row["Name"], row["Category"], row["Result"]) == ("p", "strong copyleft", "denied")


@pytest.mark.parametrize(
    "text, expected",
    [
        (MIT, ["MIT"]),
        ("  Apache License\n  Version 2.0, January 2004", ["Apache-2.0"]),
        ("GNU LESSER GENERAL PUBLIC LICENSE\n Version 2.1, February 1999", ["LGPL-2.1"]),
        ("GNU AFFERO GENERAL PUBLIC LICENSE\nVersion 3, 19 November 2007", ["AGPL-3.0"]),
        (BSD, ["BSD-2-Clause"]),
        (BSD + " endorse or promote products derived from", ["BSD-3-Clause"]),
        (
            "Mozilla Public License Version 2.0" + " x" * 300 + " GNU General Public License, "
            "Version 2.0",
            ["MPL-2.0"],
        ),
        (MIT + "\n\nApache License\nVersion 2.0, January 2004", ["Apache-2.0", "MIT"]),
        ("All rights reserved.", []),
    ],
)
def test_detect_licenses(text: str, expected: list[str]) -> None:
    assert detect_licenses(text) == expected


def tarball(files: dict[str, str]) -> bytes:
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w:gz") as archive:
        for name, content in files.items():
            info = tarfile.TarInfo(name)
            info.size = len(content.encode())
            archive.addfile(info, io.BytesIO(content.encode()))
        link = tarfile.TarInfo("package/LICENSE-link")
        link.type, link.linkname = tarfile.SYMTYPE, "/etc/passwd"
        archive.addfile(link)
    return buffer.getvalue()


@pytest.fixture
def pages(monkeypatch: pytest.MonkeyPatch) -> dict[str, bytes]:
    """Fake registries: maps URLs to response bodies."""
    contents: dict[str, bytes] = {}

    def get(url: str, **_: Any) -> requests.Response:
        response = requests.Response()
        response.status_code = 200 if url in contents else 404
        response._content = contents.get(url, b"")
        return response

    monkeypatch.setattr(requests, "get", get)
    return contents


def npm_package(pages: dict[str, bytes], license_name: str | None = None) -> None:
    registry = "https://registry.npmjs.org"
    metadata = {"dist": {"tarball": f"{registry}/p/-/p-1.0.0.tgz"}}
    pages[f"{registry}/p/1.0.0"] = json.dumps({**metadata, "license": license_name}).encode()
    pages[f"{registry}/p/-/p-1.0.0.tgz"] = tarball(
        {
            "package/LICENSE": MIT,
            "package/license.js": "code",
            "package/vendor/x/COPYING.txt": "GNU GENERAL PUBLIC LICENSE Version 3",
            "package/README.md": "readme",
        }
    )


def test_npm_license_is_detected_from_the_package(pages: dict[str, bytes]) -> None:
    npm_package(pages)
    service = LicenseService(Logger("CRITICAL"))

    licenses = service.get_licenses_npm("p", "1.0.0")

    # Licenses of bundled code do not apply to the package itself
    assert [(lic.name, lic.source.value) for lic in licenses] == [("MIT", "detected")]
    files = service.get_license_files(Dependency("alias", "npm:p@1.0.0", ProjectType.NPM))
    assert [file.path for file in files] == ["LICENSE", "vendor/x/COPYING.txt"]


def test_detection_can_be_disabled(pages: dict[str, bytes]) -> None:
    npm_package(pages)

    licenses = LicenseService(Logger("CRITICAL"), detect=False).get_licenses_npm("p", "1.0.0")

    assert [lic.source for lic in licenses] == [LicenseSource.UNKNOWN]


def test_damaged_jar_is_skipped(pages: dict[str, bytes]) -> None:
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w", zipfile.ZIP_DEFLATED) as archive:
        archive.writestr("LICENSE", MIT * 20)
    content = bytearray(buffer.getvalue())
    content[37:60] = b"\xff" * 23  # Start of the compressed data
    pages["https://repo1.maven.org/maven2/g/a/1/a-1.jar"] = bytes(content)

    assert ArchiveService(Logger("CRITICAL")).get_license_files("g:a", "1", ProjectType.MAVEN) == []


def test_maven_license_files(pages: dict[str, bytes]) -> None:
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as archive:
        archive.writestr("META-INF/LICENSE.txt", MIT)
        archive.writestr("META-INF/NOTICE", "Notice")
        archive.writestr("a/License.class", "code")
    pages["https://repo1.maven.org/maven2/g/a/1/a-1.jar"] = buffer.getvalue()
    service = ArchiveService(Logger("CRITICAL"))

    files = service.get_license_files("g:a", "1", ProjectType.MAVEN)

    assert [file.path for file in files] == ["META-INF/LICENSE.txt", "META-INF/NOTICE"]
    assert all(file.is_top_level for file in files)


@pytest.mark.parametrize("content", [b"", b"broken", tarball({})[:40]])
def test_broken_archives_are_skipped(pages: dict[str, bytes], content: bytes) -> None:
    pages["https://static.crates.io/crates/c/c-1.0.0.crate"] = content
    service = ArchiveService(Logger("CRITICAL"))

    assert service.get_license_files("c", "1.0.0", ProjectType.CARGO) == []


def test_oversized_archives_are_rejected(
    pages: dict[str, bytes], monkeypatch: pytest.MonkeyPatch
) -> None:
    url = "https://static.crates.io/crates/c/c-1.0.0.crate"
    pages[url] = tarball({"c-1.0.0/LICENSE": MIT, "c-1.0.0/data": " " * 1000000})

    def read() -> int:
        service = ArchiveService(Logger("CRITICAL"))
        return len(service.get_license_files("c", "1.0.0", ProjectType.CARGO))

    assert len(pages[url]) < 10000
    assert read() == 1
    monkeypatch.setattr(archive_service, "MAX_UNPACKED_SIZE", 500000)
    assert read() == 0


@pytest.mark.parametrize(
    "cell, expected",
    [
        ("=HYPERLINK(1)", "'=HYPERLINK(1)"),
        ("@SUM(1)", "'@SUM(1)"),
        ("-1", "'-1"),
        ("MIT; =1+1", "MIT; '=1+1"),
        ("@types/node", "@types/node"),
        ("lodash", "lodash"),
        (None, ""),
    ],
)
def test_escape_cells(cell: str | None, expected: str) -> None:
    assert escape_cells([cell]) == [expected]


@pytest.mark.parametrize(
    "url, expected",
    [
        ("git+ssh://git@github.com/a/b.git#v1", "git+ssh://git@github.com/a/b.git#v1"),
        ("https://user:pa@ss@example.com/a", "https://example.com/a"),
        ("https://git@evil:pw@example.com/a", "https://example.com/a"),
        ("https://token@example.com?key=1", "https://example.com"),
        ("https://example.com/@scope/a", "https://example.com/@scope/a"),
        ("^1.0.0", "^1.0.0"),
    ],
)
def test_strip_credentials(url: str, expected: str) -> None:
    assert strip_credentials(url) == expected


def test_license_texts_are_exported(make_scanner: Any, pages: dict[str, bytes]) -> None:
    npm_package(pages, "MIT")
    dependencies = [
        Dependency("p", "1.0.0", ProjectType.NPM, licenses=[License("MIT")]),
        Dependency("q", "1.0.0", ProjectType.NPM),
        Dependency("dev", "1.0.0", ProjectType.NPM, scope=Scope.DEV),
    ]

    path, missing = make_scanner({}).export_license_texts(dependencies)

    text = path.read_text()
    assert "Copyright (c) 2020 Someone" in text
    assert "NO LICENSE FILE FOUND" in text
    assert "dev 1.0.0" not in text
    assert missing == [dependencies[1]]

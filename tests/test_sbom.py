# SPDX-FileCopyrightText: 2025 Marc Jose <marc@hahn-jose.de>
# SPDX-License-Identifier: MIT

"""Tests for the export as SBOM and HTML page."""

import json
from pathlib import Path
from typing import Any

import pytest
from defusedxml import ElementTree

from depscan.config import Config
from depscan.main import DependencyScanner
from depscan.models.dependency import (
    Dependency,
    License,
    LicenseSource,
    ProjectType,
    Scope,
    Severity,
    Vulnerability,
)
from depscan.utils.logger import Logger
from depscan.utils.spdx import to_valid_expression

EVIL = '"><script>alert(1)</script>\x01'
CDX = "{http://cyclonedx.org/schema/bom/1.6}"


@pytest.fixture
def scanner(tmp_path: Path) -> DependencyScanner:
    scanner = DependencyScanner(Config(output_dir=tmp_path), Logger("CRITICAL"))
    scanner.project_name = "demo"
    return scanner


def npm(name: str, *licenses: License, nested: Any = (), **options: Any) -> Dependency:
    version = options.pop("version", "1.0.0")
    return Dependency(
        name,
        version,
        ProjectType.NPM,
        licenses=list(licenses),
        dependencies=list(nested),
        **options,
    )


def export(scanner: DependencyScanner, output_format: str, *dependencies: Dependency) -> Any:
    text = scanner.export_results(list(dependencies), output_format).read_text(encoding="utf-8")
    return json.loads(text) if output_format in ("cyclonedx", "spdx") else text


def by_name(items: list[dict[str, Any]]) -> dict[str, dict[str, Any]]:
    return {item["name"]: item for item in items}


def test_cyclonedx_graph(scanner: DependencyScanner) -> None:
    shared = npm("@s/shared", scope=Scope.OPTIONAL)
    a = npm("a", nested=[shared])
    tool = npm("tool", nested=[shared.as_reference(Scope.RUNTIME), npm("deep")], scope=Scope.DEV)
    scanner.incomplete = {a}

    content = export(scanner, "cyclonedx", a, tool)

    assert content["metadata"]["component"]["name"] == "demo"
    assert {d["ref"]: d["dependsOn"] for d in content["dependencies"]} == {
        "project": ["pkg:npm/a@1.0.0", "pkg:npm/tool@1.0.0"],
        "pkg:npm/a@1.0.0": ["pkg:npm/%40s/shared@1.0.0"],
        "pkg:npm/%40s/shared@1.0.0": [],
        "pkg:npm/tool@1.0.0": ["pkg:npm/%40s/shared@1.0.0", "pkg:npm/deep@1.0.0"],
        "pkg:npm/deep@1.0.0": [],
    }
    scopes = {name: item["scope"] for name, item in by_name(content["components"]).items()}
    assert scopes == {
        "a": "required",
        "@s/shared": "optional",
        "tool": "excluded",
        "deep": "excluded",
    }
    assert content["compositions"] == [
        {"aggregate": "incomplete", "dependencies": ["pkg:npm/a@1.0.0"]}
    ]
    assert "vulnerabilities" not in content


@pytest.mark.parametrize(
    "dependency, purl",
    [
        (npm("alias", version="npm:b@2.0.0"), "pkg:npm/b@2.0.0"),
        (Dependency("g.h:a", "1.0", ProjectType.MAVEN), "pkg:maven/g.h/a@1.0"),
        (Dependency("g.h:a", "1.0", ProjectType.GRADLE), "pkg:maven/g.h/a@1.0"),
        (Dependency("g.h:a", "$v", ProjectType.GRADLE), None),
        (Dependency("a", "1.0+x", ProjectType.PYTHON), "pkg:pypi/a@1.0%2Bx"),
        (npm("a", version="git+https://example.com/a"), None),
    ],
)
def test_package_urls(scanner: DependencyScanner, dependency: Dependency, purl: str | None) -> None:
    (component,) = export(scanner, "cyclonedx", dependency)["components"]

    assert component.get("purl") == purl


def test_aliases_are_merged(scanner: DependencyScanner) -> None:
    content = export(scanner, "cyclonedx", npm("a"), npm("alias", version="npm:a@1.0.0"))

    assert [item["bom-ref"] for item in content["components"]] == ["pkg:npm/a@1.0.0"]


def test_cyclonedx_licenses(scanner: DependencyScanner) -> None:
    dependencies = [
        npm("id", License("mit", url="https://e.org/x")),
        npm("expression", License("(MIT OR Apache-2.0)")),
        npm("several", License("MIT OR ISC"), License("Custom", url="javascript:1")),
        npm("detected", License("MIT", source=LicenseSource.DETECTED)),
        npm("unknown", License("Unknown", source=LicenseSource.UNKNOWN)),
    ]

    components = by_name(export(scanner, "cyclonedx", *dependencies)["components"])

    declared = {"acknowledgement": "declared"}
    assert components["id"]["licenses"] == [
        {"license": {"id": "MIT", **declared, "url": "https://e.org/x"}}
    ]
    assert components["expression"]["licenses"] == [{"expression": "MIT OR Apache-2.0", **declared}]
    assert components["several"]["licenses"] == [
        {"license": {"name": "MIT OR ISC", **declared}},
        {"license": {"name": "Custom", **declared}},
    ]
    assert components["detected"]["licenses"] == [{"license": {"id": "MIT"}}]
    assert "licenses" not in components["unknown"]


def test_spdx_licenses(scanner: DependencyScanner) -> None:
    dependencies = [
        npm("declared", License("(MIT OR Apache-2.0)")),
        npm("custom", License("Custom 1")),
        npm("several", License("MIT"), License("ISC")),
        npm("other", License("MIT", source=LicenseSource.OTHER_VERSION)),
    ]

    content = export(scanner, "spdx", *dependencies)

    packages = by_name(content["packages"])
    licenses = {name: item["licenseDeclared"] for name, item in packages.items()}
    (unknown,) = content["hasExtractedLicensingInfos"]
    assert unknown["name"] == "Custom 1"
    assert licenses == {
        "demo": "NOASSERTION",
        "declared": "MIT OR Apache-2.0",
        "custom": unknown["licenseId"],
        # Only published for another version, or without stating how the licenses relate
        "several": "NOASSERTION",
        "other": "NOASSERTION",
    }
    assert packages["other"]["licenseComments"] == "Found by depscan: MIT (other_version)"


def test_spdx_relationships(scanner: DependencyScanner) -> None:
    a = npm("a", nested=[npm("b")])
    scanner.cut_off = {a.dependencies[0]}
    scanner.failed_files = [Path("x")]

    content = export(scanner, "spdx", a, npm("t", scope=Scope.DEV))

    names = {item["SPDXID"]: item["name"] for item in content["packages"]}
    assert {
        (
            names.get(item["spdxElementId"], item["spdxElementId"]),
            item["relationshipType"],
            names.get(item["relatedSpdxElement"], item["relatedSpdxElement"]),
        )
        for item in content["relationships"]
    } == {
        ("SPDXRef-DOCUMENT", "DESCRIBES", "demo"),
        ("demo", "DEPENDS_ON", "a"),
        ("t", "DEV_DEPENDENCY_OF", "demo"),
        ("a", "DEPENDS_ON", "b"),
        ("b", "DEPENDS_ON", "NOASSERTION"),
        ("demo", "DEPENDS_ON", "NOASSERTION"),
    }


def test_vulnerabilities(scanner: DependencyScanner) -> None:
    vulnerability = Vulnerability("GHSA-1", Severity.HIGH, ["CVE-1"], "Summary", ["1.0.1"])
    package = npm("a", vulnerabilities=[vulnerability])

    (found,) = export(scanner, "cyclonedx", package)["vulnerabilities"]
    assert (found["id"], found["ratings"]) == ("GHSA-1", [{"severity": "high"}])
    assert found["affects"] == [{"ref": "pkg:npm/a@1.0.0"}]
    assert found["references"][0]["id"] == "CVE-1"
    assert "https://osv.dev/vulnerability/GHSA-1" in export(scanner, "spdx-tv", package)
    assert "CVE-1" in export(scanner, "html", package, npm("b"))
    assert "Not checked: b 1.0.0" in export(scanner, "html", package, npm("b"))
    assert "Not checked." in export(scanner, "html", npm("b"))


def test_foreign_text_is_escaped(scanner: DependencyScanner) -> None:
    text = EVIL + "</text>\nPackageName: forged"
    dependency = npm(
        text,
        License(text, url="javascript:alert(1)"),
        version=text,
        repository_url="javascript:alert(1)",
        vulnerabilities=[Vulnerability("GHSA-1", Severity.LOW, [text], text, [text])],
    )

    page = export(scanner, "html", dependency)
    assert "<script" not in page
    assert "javascript:" not in page

    root = ElementTree.fromstring(export(scanner, "cyclonedx-xml", dependency))
    names = [item.text or "" for item in root.findall(f"{CDX}components/{CDX}component/{CDX}name")]
    assert len(names) == 1 and names[0].startswith('"><script>')

    lines = export(scanner, "spdx-tv", dependency).splitlines()
    assert sum(line.startswith("PackageName:") for line in lines) == 2


@pytest.mark.parametrize("text", ["</text>", "</te</text>xt>", "<text>", "</TEXT>"])
def test_text_markers_are_removed(scanner: DependencyScanner, text: str) -> None:
    dependency = npm(text, License(text), version=text)
    scanner.project_name = text

    content = export(scanner, "spdx-tv", dependency)

    for line in content.lower().splitlines():
        assert line.count("<text>") == line.count("</text>") <= 1
        assert "<text>" not in line or line.endswith("</text>")


@pytest.mark.parametrize(
    "name, expected",
    [
        ("mit", "MIT"),
        ("MIT OR (Apache-2.0 AND ISC)", "MIT OR (Apache-2.0 AND ISC)"),
        ("gpl-2.0-ONLY with classpath-exception-2.0", "GPL-2.0-only WITH Classpath-exception-2.0"),
        ("GPL-2.0+", "GPL-2.0+"),
        ("MIT-only", None),
        ("MIT WITH unknown", None),
        ("MIT OR Custom", None),
        ("UNLICENSED", None),
        ("SEE LICENSE IN x", None),
    ],
)
def test_valid_expressions(name: str, expected: str | None) -> None:
    assert to_valid_expression(name) == expected

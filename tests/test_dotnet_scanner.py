# SPDX-FileCopyrightText: 2025 Marc Jose <marc@hahn-jose.de>
# SPDX-License-Identifier: MIT

"""Tests for .NET projects and packages from NuGet."""

import json
import tracemalloc
from pathlib import Path
from typing import Any

import pytest

from depscan.main import DependencyScanner
from depscan.models.dependency import Dependency, ProjectType
from depscan.utils.nuget_version import (
    normalize_version,
    parse_framework,
    select_framework,
    select_version,
)

Files = dict[str, str]


class Response:
    """Response of the fake registry."""

    def __init__(self, text: str | None) -> None:
        self.status_code = 404 if text is None else 200
        self.text = text or ""
        self.content = self.text.encode()

    def raise_for_status(self) -> None:
        """Do nothing, because only 404 is used."""


class FakeNuGet:
    """Registry with packages of the test."""

    def __init__(self) -> None:
        self.versions: dict[str, list[str]] = {}
        self.pages: dict[str, str] = {}

    def add(
        self,
        name: str,
        version: str,
        dependencies: str = "",
        license_xml: str = '<license type="expression">MIT</license>',
    ) -> None:
        """Publish a package."""
        self.versions.setdefault(name.lower(), []).append(version)
        self.pages[f"{name.lower()}/{version}/{name.lower()}.nuspec"] = (
            '<package xmlns="http://schemas.microsoft.com/packaging/2013/05/nuspec.xsd"><metadata>'
            f"<id>{name}</id><version>{version}</version>{license_xml}"
            f"<dependencies>{dependencies}</dependencies></metadata></package>"
        )

    def get(self, url: str, **_: Any) -> Response:
        """Answer a request."""
        path = url.removeprefix("https://api.nuget.org/v3-flatcontainer/")
        assert path != url
        if path.endswith("/index.json"):
            versions = self.versions.get(path.removesuffix("/index.json"))
            return Response(json.dumps({"versions": versions}) if versions else None)
        return Response(self.pages.get(path))


@pytest.fixture
def nuget() -> FakeNuGet:
    """Provide an empty registry."""
    return FakeNuGet()


@pytest.fixture
def scan(nuget: FakeNuGet, make_scanner: Any, tmp_path: Path) -> Any:
    """Return a function that scans a project with the given files."""

    def run(files: Files, **options: Any) -> tuple[DependencyScanner, list[Dependency]]:
        for name, content in files.items():
            path = tmp_path / "project" / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(content)
        scanner = make_scanner({}, **options)
        scanner.nuget_registry.http = nuget
        scanner.license_service.archive_service.http = nuget
        return scanner, scanner.scan_project(tmp_path / "project")

    return run


def project(items: str, framework: str = "net8.0", properties: str = "") -> str:
    """Render a project file."""
    return (
        f"<Project><PropertyGroup><TargetFramework>{framework}</TargetFramework>{properties}"
        f"</PropertyGroup><ItemGroup>{items}</ItemGroup></Project>"
    )


def package(name: str, version: str = "", extra: str = "") -> str:
    """Render a package reference."""
    attribute = f' Version="{version}"' if version else ""
    return f'<PackageReference Include="{name}"{attribute} {extra}/>'


def summarize(dependencies: list[Dependency]) -> list[tuple[str, str, str]]:
    """Get name, version and scope."""
    return [(dep.name, dep.version, dep.scope.value) for dep in dependencies]


VERSIONS = ["1.0.0", "1.0.1", "1.1.0", "1.2.0-beta1", "1.2.0", "2.0.0-rc.1", "2.0.0", "2.1.0"]


@pytest.mark.parametrize(
    "requirement, expected",
    [
        ("1.0", "1.0.0"),
        ("1.0.5", "1.1.0"),
        ("[1.0.1]", "1.0.1"),
        ("[1.0, 2.0)", "1.0.0"),
        ("(1.0,2.0)", "1.0.1"),
        ("(,1.1]", "1.0.0"),
        ("1.*", "1.2.0"),
        ("1.0.*", "1.0.1"),
        ("*", "2.1.0"),
        ("1.2.0-beta1", "1.2.0-beta1"),
        ("9", None),
        ("$(Version)", None),
        ("[1.0", None),
        ("", None),
    ],
)
def test_versions(requirement: str, expected: str | None) -> None:
    assert select_version(requirement, VERSIONS) == expected


@pytest.mark.parametrize(
    "version, expected",
    [("1", "1.0.0"), ("1.2.3.0", "1.2.3"), ("1.2.3.4-A+b", "1.2.3.4-A"), ("x", None)],
)
def test_normalized_versions(version: str, expected: str | None) -> None:
    assert normalize_version(version) == expected


@pytest.mark.parametrize(
    "target, available, expected",
    [
        ("net8.0", [".NETStandard2.0", "net6.0", ".NETFramework4.5", ""], "net6.0"),
        ("net8.0", ["net9.0", ".NETStandard2.1"], ".NETStandard2.1"),
        ("net8.0", [".NETFramework4.6.1"], None),
        ("net472", ["net45", ".NETStandard2.0"], "net45"),
        ("net45", [".NETStandard2.0", ""], ""),
        ("net8.0", ["net6.0", "net6.0-windows7.0"], "net6.0"),
        ("net8.0-windows", ["net6.0", "net6.0-windows7.0"], "net6.0-windows7.0"),
    ],
)
def test_frameworks(target: str, available: list[str], expected: str | None) -> None:
    framework = parse_framework(target)

    assert framework
    assert select_framework(framework, available) == expected


def test_project(nuget: FakeNuGet, scan: Any) -> None:
    nuget.add(
        "Lib",
        "1.0.0",
        '<group targetFramework="net6.0"><dependency id="nested" version="1.0"/></group>'
        '<group targetFramework=".NETFramework4.5"><dependency id="Old" version="1.0"/></group>',
    )
    nuget.add("Nested", "1.0.0")
    nuget.add("Analyzer", "2.0.0")
    items = package("lib", "1.0") + package(
        "Analyzer", "2.0", 'PrivateAssets="all" IncludeAssets="runtime; build; analyzers"'
    )

    scanner, found = scan({"app.csproj": project(items)})

    # Names are written as in the registry
    assert summarize(found) == [("Lib", "1.0.0", "runtime"), ("Analyzer", "2.0.0", "build")]
    assert summarize(found[0].dependencies) == [("Nested", "1.0.0", "runtime")]
    assert found[0].project_type is ProjectType.NUGET
    assert found[0].licenses[0].name == "MIT"
    assert found[0].licenses[0].source.value == "declared"
    assert not scanner.incomplete


def test_dependencies_for_all_frameworks(nuget: FakeNuGet, scan: Any) -> None:
    groups = "".join(
        f'<group targetFramework="{name}"><dependency id="{package}" version="1.0"/></group>'
        for name, package in (("net6.0", "New"), ("net45", "Old"), ("netstandard2.0", "Std"))
    )
    nuget.add("Lib", "1.0.0", groups)
    for name in ("New", "Old", "Std"):
        nuget.add(name, "1.0.0")

    def names(framework: str) -> list[str]:
        _, (lib,) = scan({"app.csproj": project(package("Lib", "1.0"), framework)})
        return [dep.name for dep in lib.dependencies]

    assert names("net8.0") == ["New"]
    assert names("net48") == ["Old"]
    # Nothing is left out if the framework is not known
    assert names("$(Unknown)") == ["New", "Old", "Std"]


def test_versions_from_other_files(nuget: FakeNuGet, scan: Any) -> None:
    for name in ("A", "B", "C", "Global"):
        for version in ("1.0.0", "2.0.0"):
            nuget.add(name, version)
    files = {
        "Directory.Build.props": "<Project><PropertyGroup><BVersion>2.0.0</BVersion>"
        "</PropertyGroup></Project>",
        "Directory.Packages.props": '<Project><ItemGroup><PackageVersion Include="a" '
        'Version="2.0.0"/><PackageVersion Include="C" Version="2.0.0"/>'
        '<GlobalPackageReference Include="Global" Version="1.0.0"/></ItemGroup></Project>',
        "src/app/app.csproj": project(
            package("A")
            + package("B", "$(BVersion)")
            + '<PackageReference Include="C"><VersionOverride>1.0.0</VersionOverride>'
            "</PackageReference>"
        ),
    }

    _, found = scan(files)

    assert summarize(found) == [
        ("Global", "1.0.0", "build"),
        ("A", "2.0.0", "runtime"),
        ("B", "2.0.0", "runtime"),
        ("C", "1.0.0", "runtime"),
    ]


def test_conditions_are_not_evaluated(nuget: FakeNuGet, scan: Any) -> None:
    nuget.add("A", "1.0.0")
    nuget.add("A", "2.0.0")
    nuget.add("B", "1.0.0")
    items = (
        package("A", "1.0.0", "Condition=\"'$(X)' == '1'\"")
        + package("A", "2.0.0", "Condition=\"'$(X)' == '2'\"")
        + package("B", "$(V)")
    )
    properties = "<V Condition=\"'$(X)' == ''\">1.0.0</V><V Condition=\"'$(X)' == '1'\">2</V>"

    _, found = scan({"app.csproj": project(items, properties=properties)})

    assert summarize(found) == [
        ("A", "1.0.0", "runtime"),
        ("A", "2.0.0", "runtime"),
        ("B", "unknown", "runtime"),
    ]


def test_test_projects_and_libraries(nuget: FakeNuGet, scan: Any) -> None:
    nuget.add("Microsoft.NET.Test.Sdk", "1.0.0")
    library = (
        "<Reference Include='Own, Version=1'><HintPath>..\\libs\\Own.dll</HintPath></Reference>"
    )
    restored = "<Reference Include='P'><HintPath>..\\packages\\P.1\\P.dll</HintPath></Reference>"

    _, found = scan(
        {
            "a/app.csproj": project(library + restored),
            "b/test.csproj": project(package("Microsoft.NET.Test.Sdk", "1.0.0")),
        }
    )

    assert summarize(found) == [
        ("Own", "unknown", "runtime"),
        ("Microsoft.NET.Test.Sdk", "1.0.0", "dev"),
    ]


def test_packages_config(nuget: FakeNuGet, scan: Any) -> None:
    nuget.add("A", "1.0.0", '<dependency id="B" version="1.0"/>')
    nuget.add("B", "1.0.0")
    nuget.add("B", "3.0.0")
    config = (
        '<packages><package id="A" version="1.0.0" targetFramework="net472"/>'
        '<package id="B" version="3.0.0" targetFramework="net472" developmentDependency="true"/>'
        "</packages>"
    )

    _, found = scan({"packages.config": config})

    assert summarize(found) == [("A", "1.0.0", "runtime"), ("B", "3.0.0", "dev")]
    # Only one version is installed
    assert summarize(found[0].dependencies) == [("B", "3.0.0", "runtime")]


def test_lock_file(nuget: FakeNuGet, scan: Any) -> None:
    for name, version in (("A", "1.5.0"), ("B", "1.0.0"), ("B", "4.0.0"), ("Hidden", "1.0.0")):
        nuget.add(name, version)
    lock = {
        "version": 1,
        "dependencies": {
            "net8.0": {
                "A": {"type": "Direct", "resolved": "1.5.0", "dependencies": {"b": "1.0.0"}},
                "B": {"type": "Transitive", "resolved": "4.0.0"},
                "Hidden": {"type": "Direct", "resolved": "1.0.0"},
                "own": {"type": "Project"},
            }
        },
    }

    scanner, found = scan(
        {"app.csproj": project(package("A", "1.*")), "packages.lock.json": json.dumps(lock)}
    )

    # Packages are reported even if the reference to them was not found
    assert summarize(found) == [("A", "1.5.0", "runtime"), ("Hidden", "1.0.0", "runtime")]
    assert summarize(found[0].dependencies) == [("B", "4.0.0", "runtime")]
    assert not scanner.failed_files


def test_broken_lock_file_is_reported(nuget: FakeNuGet, scan: Any) -> None:
    nuget.add("A", "1.0.0")

    scanner, found = scan({"app.csproj": project(package("A", "1.0")), "packages.lock.json": "{"})

    assert summarize(found) == [("A", "1.0.0", "runtime")]
    assert [path.name for path in scanner.failed_files] == ["app.csproj"]


NUGET_ORG = '<add key="nuget" value="https://api.nuget.org/v3/index.json"/>'


@pytest.mark.parametrize(
    "sources, expected",
    [
        (NUGET_ORG, "declared"),
        (NUGET_ORG + '<add key="own" value="https://example.com/index.json"/>', "inferred"),
        ('<add key="own" value="https://api.nuget.org.example.com/index.json"/>', "inferred"),
        ('<add key="own" value="./packages"/>', "inferred"),
        ("<broken", "inferred"),
    ],
)
def test_other_package_sources(nuget: FakeNuGet, scan: Any, sources: str, expected: str) -> None:
    nuget.add("A", "1.0.0")
    config = f"<configuration><packageSources>{sources}</packageSources></configuration>"

    _, (a,) = scan({"nuget.config": config, "src/app.csproj": project(package("A", "1.0"))})

    assert a.licenses[0].source.value == expected


@pytest.mark.parametrize(
    "license_xml, name, source",
    [
        ('<license type="expression">MIT OR Apache-2.0</license>', "MIT OR Apache-2.0", "declared"),
        ("<licenseUrl>https://licenses.nuget.org/MIT</licenseUrl>", "MIT", "declared"),
        (
            "<licenseUrl>http://www.apache.org/licenses/LICENSE-2.0.txt</licenseUrl>",
            "Apache-2.0",
            "declared",
        ),
        # The content of other pages can change
        ("<licenseUrl>https://example.com/licenses/MIT</licenseUrl>", "Unknown", "unknown"),
        ('<license type="file">LICENSE.txt</license>', "Unknown", "unknown"),
        ("", "Unknown", "unknown"),
    ],
)
def test_licenses(nuget: FakeNuGet, scan: Any, license_xml: str, name: str, source: str) -> None:
    nuget.add("A", "1.0.0", license_xml=license_xml)

    _, (a,) = scan({"app.csproj": project(package("A", "1.0"))})

    assert (a.licenses[0].name, a.licenses[0].source.value) == (name, source)


def test_imports_stay_in_the_project(nuget: FakeNuGet, scan: Any, tmp_path: Path) -> None:
    for version in ("1.0.0", "2.0.0"):
        nuget.add("A", version)
    (tmp_path / "outside").mkdir()
    (tmp_path / "outside" / "x.props").write_text(
        "<Project><PropertyGroup><V>2.0.0</V></PropertyGroup></Project>"
    )
    inside = "<Project><PropertyGroup><W>1.0.0</W></PropertyGroup></Project>"
    content = (
        "<Project><Import Project='..\\..\\outside\\x.props'/>"
        "<Import Project='$(MSBuildThisFileDirectory)..\\y.props'/>"
        "<Import Project='//server/share/z.props'/>"
        f"<ItemGroup>{package('A', '$(V)')}{package('A', '$(W)')}</ItemGroup></Project>"
    )

    _, found = scan({"src/app.csproj": content, "y.props": inside})

    assert summarize(found) == [("A", "unknown", "runtime"), ("A", "1.0.0", "runtime")]


def test_nested_properties_do_not_exhaust_memory(nuget: FakeNuGet, scan: Any) -> None:
    properties = "<P0>xxxxxxxxxx</P0>" + "".join(
        f"<P{i}>{f'$(P{i - 1})' * 20}</P{i}>" for i in range(1, 10)
    )

    _, found = scan({"app.csproj": project(package("A", "$(P9)"), properties=properties)})

    assert summarize(found) == [("A", "unknown", "runtime")]


def test_long_properties_do_not_exhaust_memory(nuget: FakeNuGet, scan: Any) -> None:
    properties = f"<Long>{'x' * 1_000_000}</Long>"
    items = package("A", "$(Long)" * 100_000) + package("B", "$(Long)$(Long)")
    tracemalloc.start()

    _, found = scan({"app.csproj": project(items, properties=properties)})
    peak = tracemalloc.get_traced_memory()[1]
    tracemalloc.stop()

    assert [dep.version for dep in found] == ["unknown", "unknown"]
    assert peak < 100_000_000


@pytest.mark.parametrize("name", ["packages.lock.json", "packages.app.lock.json"])
def test_symlinked_lock_files_are_not_read(
    nuget: FakeNuGet, scan: Any, tmp_path: Path, name: str
) -> None:
    for version in ("1.0.0", "9.9.9"):
        nuget.add("A", version)
    entry = {"type": "Direct", "resolved": "9.9.9"}
    (tmp_path / "secret").write_text(json.dumps({"dependencies": {"net8.0": {"A": entry}}}))
    (tmp_path / "project").mkdir()
    (tmp_path / "project" / name).symlink_to(tmp_path / "secret")

    scanner, found = scan({"app.csproj": project(package("A", "1.0"))})

    assert summarize(found) == [("A", "1.0.0", "runtime")]
    assert [path.name for path in scanner.failed_files] == ["app.csproj"]


@pytest.mark.parametrize(
    "content", ["<Project>", '<!DOCTYPE x [<!ENTITY a "b">]><Project>&a;</Project>']
)
def test_invalid_project(scan: Any, content: str) -> None:
    scanner, found = scan({"app.csproj": content})

    assert not found
    assert [path.name for path in scanner.failed_files] == ["app.csproj"]


@pytest.mark.parametrize("name", ["../../x", "a/b", "a?b", ""])
def test_invalid_names_are_not_requested(scan: Any, name: str) -> None:
    _, found = scan({"app.csproj": project(package("A", "1.0").replace('"A"', f'"{name}"'))})

    assert all(dep.version == "unknown" for dep in found)

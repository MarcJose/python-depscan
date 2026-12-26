# SPDX-FileCopyrightText: 2025 Marc Jose <marc@hahn-jose.de>
# SPDX-License-Identifier: MIT

"""Tests for reading Gradle build files."""

import time
from pathlib import Path
from typing import Any

import pytest


@pytest.mark.parametrize(
    "line, expected",
    [
        ("implementation 'g:a:1'", [("g:a", "1")]),
        ('implementation("g:a:1")', [("g:a", "1")]),
        ("implementation('g:a:1') { transitive = false }", [("g:a", "1")]),
        ("implementation 'g:a:1', 'g:b:2'", [("g:a", "1"), ("g:b", "2")]),
        ("implementation 'g:a'", [("g:a", "unknown")]),
        ('implementation("g:a")', [("g:a", "unknown")]),
        ('implementation(platform("g:bom:1"))', [("g:bom", "1")]),
        ("implementation platform('g:bom:1')", [("g:bom", "1")]),
        ("implementation group: 'g', name: 'a', version: '1'", [("g:a", "1")]),
        ("implementation group: 'g', name: 'a'", [("g:a", "unknown")]),
        ('implementation(group = "g", name = "a", version = "1")', [("g:a", "1")]),
        ("implementation 'g:a:1:sources'", [("g:a", "1")]),
        ("implementation 'g:a:1@aar'", [("g:a", "1")]),
        ('implementation "g:a:$version"', [("g:a", "$version")]),
        ("// implementation 'g:a:1'", []),
        ("/* implementation 'g:a:1'\n*/", []),
        ("url 'https://example.com/a'\nimplementation 'g:a:1' // why", [("g:a", "1")]),
        ("implementation project(':module')", []),
        ('implementation(project(":module"))', []),
        ("dependsOn 'module:task'", []),
        ("include 'x:y'", []),
    ],
)
def test_notations(
    make_scanner: Any, tmp_path: Path, line: str, expected: list[tuple[str, str]]
) -> None:
    project = tmp_path / "project"
    project.mkdir()
    (project / "build.gradle").write_text(f"dependencies {{\n    {line}\n}}\n")

    found = make_scanner({}, max_depth=1).scan_project(project)

    assert [(dep.name, dep.version) for dep in found] == expected


CATALOG = """
[versions]
some-lib = "1.2"
rich = { strictly = "[1,2)", prefer = "1.5" }
[libraries]
some-lib = { module = "g:some", version.ref = "some-lib" }
other_lib = { group = "g", name = "other", version = "3" }
short = "g:short:4"
managed = { module = "g:managed" }
rich = { module = "g:rich", version.ref = "rich" }
[bundles]
all = ["some-lib", "short"]
"""


def scan(make_scanner: Any, project: Path, files: dict[str, str]) -> list[tuple[str, str]]:
    for name, content in files.items():
        path = project / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content)
    found = make_scanner({}, max_depth=1).scan_project(project)
    return [(dep.name, dep.version) for dep in found]


@pytest.mark.parametrize(
    "definition, version",
    [
        ("def v = '1'", "$v"),
        ("def v = '1'", "${v}"),
        ("ext.v = '1'", "$v"),
        ("ext.v = '1'", "${rootProject.ext.v}"),
        ("ext {\n  v = '1'\n}", "${project.v}"),
        ("ext { set('v', '1') }", "$v"),
        ("ext['v'] = '1'", "${property('v')}"),
        ('val v = "1"', "$v"),
        ('val v: String = "1"', "$v"),
        ('val v by extra("1")', "$v"),
        ('extra["a.v"] = "1"', '${project.property("a.v")}'),
        ('extra["v"] = "1"', "${extra['v']}"),
        ("ext.versions = [\n  v: '1',\n  w: '2'\n]", "${versions.v}"),
        ("ext.versions = ['v': '1']", "${versions['v']}"),
        ("version = '1'", "${project.version}"),
        ("def a = '1'\ndef v = \"$a\"", "$v"),
    ],
)
def test_variables(make_scanner: Any, tmp_path: Path, definition: str, version: str) -> None:
    content = f'{definition}\ndependencies {{\n  implementation "g:a:{version}"\n}}\n'

    assert scan(make_scanner, tmp_path / "project", {"build.gradle": content}) == [("g:a", "1")]


@pytest.mark.parametrize(
    "line",
    [
        "implementation 'g:a:' + v",
        "implementation('g:a:' + rootProject.ext.v)",
        "implementation group: 'g', name: 'a', version: v",
        'implementation(group = "g", name = "a", version = v)',
    ],
)
def test_variables_outside_of_texts(make_scanner: Any, tmp_path: Path, line: str) -> None:
    files = {"build.gradle": f"ext.v = '1'\ndependencies {{ {line} }}"}

    assert scan(make_scanner, tmp_path / "project", files) == [("g:a", "1")]


@pytest.mark.parametrize(
    "definition",
    ["", "// def v = '1'", "def v = '1'\nv = '2'", "def v = other()", "def v = '$v$v$v'"],
)
def test_unknown_and_ambiguous_variables(
    make_scanner: Any, tmp_path: Path, definition: str
) -> None:
    content = f'{definition}\ndependencies {{ implementation "g:a:${{v}}" }}'

    ((name, version),) = scan(make_scanner, tmp_path / "project", {"build.gradle": content})

    assert name == "g:a"
    assert "$" in version


def test_variables_of_parents(make_scanner: Any, tmp_path: Path) -> None:
    (tmp_path / "gradle.properties").write_text("outside=1")
    files = {
        "settings.gradle": "include ':app'",
        "gradle.properties": "# comment\nfirst = 1\nsecond=1\nthird: 1\n",
        "build.gradle": "ext.second = '2'\next.third = '2'",
        "app/build.gradle": """
            ext.third = '3'
            dependencies {
                implementation "g:a:$first"
                implementation "g:b:$second"
                implementation "g:c:$third"
                implementation "g:d:$outside"
            }
        """,
    }

    assert scan(make_scanner, tmp_path / "project", files) == [
        ("g:a", "1"),
        ("g:b", "2"),
        ("g:c", "3"),
        ("g:d", "$outside"),
    ]


def test_values_from_outside_and_secrets_are_not_used(make_scanner: Any, tmp_path: Path) -> None:
    (tmp_path / "settings.gradle").write_text("")
    (tmp_path / "gradle.properties").write_text("outside=s3cret")
    project = tmp_path / "project"
    project.mkdir()
    (project / "gradle.properties").symlink_to(tmp_path / "gradle.properties")
    files = {
        "build.gradle": "ext.repoPassword = 's3cret'\nimplementation \"g:a:$outside\"\n"
        'implementation "g:b:${repoPassword}"',
    }

    assert scan(make_scanner, project, files) == [("g:a", "$outside"), ("g:b", "${repoPassword}")]


def test_length_of_values_is_limited(make_scanner: Any, tmp_path: Path) -> None:
    content = f"ext.a = '{'$b' * 90}'\next.b = '{'x' * 199}'\nimplementation \"g:a:$a\""

    ((_, version),) = scan(make_scanner, tmp_path / "project", {"build.gradle": content})

    assert len(version) <= 200


def test_version_catalog(make_scanner: Any, tmp_path: Path) -> None:
    files = {
        "settings.gradle.kts": "",
        "gradle/libs.versions.toml": CATALOG,
        "gradle/tools.versions.toml": '[libraries]\nx = "g:x:5"',
        "app/build.gradle.kts": """
            plugins { alias(libs.plugins.some) }
            dependencies {
                implementation(libs.some.lib)
                implementation(platform(libs.other.lib))
                api(libs.managed, libs.rich)
                testImplementation(libs.bundles.all)
                compileOnly libs.missing
                runtimeOnly(tools.x)
                kapt("g:text:${libs.versions.some.lib.get()}")
            }
        """,
    }

    assert sorted(scan(make_scanner, tmp_path / "project", files)) == [
        ("g:managed", "unknown"),
        ("g:other", "3"),
        ("g:rich", "[1,2)"),
        ("g:short", "4"),
        ("g:some", "1.2"),
        ("g:text", "1.2"),
        ("g:x", "5"),
        ("unknown:libs.missing", "unknown"),
    ]


@pytest.mark.parametrize(
    "content",
    ["a" * 200000, "a = [" * 40000, "ext.a = '$a$a$a$a'\nimplementation 'g:a:$a'", "x['" * 60000],
)
def test_unusual_files_are_read_quickly(make_scanner: Any, tmp_path: Path, content: str) -> None:
    start = time.monotonic()
    scan(make_scanner, tmp_path / "project", {"build.gradle": content})
    assert time.monotonic() - start < 5

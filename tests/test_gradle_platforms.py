# SPDX-FileCopyrightText: 2025 Marc Jose <marc@hahn-jose.de>
# SPDX-License-Identifier: MIT

"""Tests for versions set by platforms and scripts of Gradle builds."""

import time
from pathlib import Path
from typing import Any

import pytest

from depscan.services.pom_service import parse_xml
from depscan.utils.gradle_platforms import find_platforms
from depscan.utils.gradle_variables import load_variables

BOOT = "org.springframework.boot:spring-boot-dependencies:3.0"
MANAGED = "io.spring.dependency-management"


def bom(properties: str = "", **versions: str) -> str:
    """Render a BOM."""
    entries = "".join(
        f"<dependency><groupId>g</groupId><artifactId>{name}</artifactId>"
        f"<version>{version}</version></dependency>"
        for name, version in versions.items()
    )
    return (
        f"<project><properties>{properties}</properties><dependencyManagement><dependencies>"
        f"{entries}</dependencies></dependencyManagement></project>"
    )


@pytest.fixture
def scan(make_scanner: Any, tmp_path: Path) -> Any:
    """Return a function that scans build files and returns the versions."""
    poms = {
        "g:bom:1": bom(a="1.1", b="1.2"),
        "g:other:1": bom(a="9"),
        BOOT: bom("<a.version>3.1</a.version>", a="${a.version}"),
    }

    def run(files: dict[str, str]) -> dict[str, str]:
        for name, text in files.items():
            path = tmp_path / "project" / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(text)
        scanner = make_scanner({}, max_depth=1)

        def fetch(group_id: str, artifact_id: str, version: str) -> Any | None:
            text = poms.get(f"{group_id}:{artifact_id}:{version}")
            return parse_xml(text.encode()) if text else None

        scanner.pom_service._fetch_raw = fetch
        found = scanner.scan_project(tmp_path / "project")
        return {dep.name: dep.version for dep in found}

    return run


@pytest.mark.parametrize(
    "content, expected",
    [
        ("dependencies { implementation platform('g:bom:1')\nimplementation 'g:a' }", "1.1"),
        ('dependencies { api(enforcedPlatform("g:bom:1"))\nimplementation("g:a") }', "1.1"),
        ("dependencies { implementation platform('g:bom:1')\nimplementation 'g:a:7' }", "7"),
        ("def v = '1'\ndependencies { api platform(\"g:bom:$v\")\napi 'g:a' }", "1.1"),
        ("dependencies { api platform(\"g:bom:$v\")\napi 'g:a' }", "unknown"),
        ("dependencies { testImplementation platform('g:bom:1')\napi 'g:a' }", "unknown"),
        ("dependencies { testImplementation platform('g:bom:1')\ntestApi 'g:a' }", "1.1"),
        (
            "dependencies { api platform('g:bom:1')\napi platform('g:other:1')\napi 'g:a' }",
            "unknown",
        ),
        ("dependencies { api platform('g:missing:1')\napi 'g:a' }", "unknown"),
        ("// api platform('g:bom:1')\ndependencies { api 'g:a' }", "unknown"),
        (
            f"plugins {{ id '{MANAGED}' version '1' }}\n"
            "dependencyManagement { imports { mavenBom 'g:bom:1' } }\ndependencies { api 'g:a' }",
            "1.1",
        ),
        (
            f"plugins {{ id 'org.springframework.boot' version '3.0'\nid '{MANAGED}' version '1' }}\n"
            "dependencies { implementation 'g:a' }",
            "3.1",
        ),
        (
            "plugins { id 'org.springframework.boot' version '3.0' }\n"
            "dependencies { implementation 'g:a' }",
            "unknown",
        ),
        (
            f"plugins {{ id 'org.springframework.boot' version '3.0'\nid '{MANAGED}' version '1' }}\n"
            "ext['a.version'] = '3.2'\ndependencies { implementation 'g:a' }",
            "3.2",
        ),
        (
            "buildscript { dependencies { classpath "
            "'org.springframework.boot:spring-boot-gradle-plugin:3.0' } }\n"
            f"apply plugin: 'org.springframework.boot'\napply plugin: '{MANAGED}'\n"
            "dependencies { implementation 'g:a' }",
            "3.1",
        ),
    ],
)
def test_versions_from_platforms(scan: Any, content: str, expected: str) -> None:
    assert scan({"build.gradle": content})["g:a"] == expected


def test_only_versions_replace_properties(tmp_path: Path) -> None:
    (tmp_path / "gradle.properties").write_text(
        "a.version=1\nbVersion=2.0-rc+1\nnexusUser=x\nrepoPassword=y\ntoken.version=z\n"
        "url.version=https://example.com\n"
    )

    variables = load_variables(tmp_path / "build.gradle", tmp_path)

    assert variables.get_versions() == {"a.version": "1", "bVersion": "2.0-rc+1"}


@pytest.mark.parametrize(
    "parent, expected",
    [
        ("subprojects { dependencies { api platform('g:bom:1') } }", "1.1"),
        ("dependencies { api platform('g:bom:1') }", "unknown"),
    ],
)
def test_platforms_of_parents(scan: Any, parent: str, expected: str) -> None:
    files = {
        "settings.gradle": "include 'app'",
        "build.gradle": parent,
        "app/build.gradle": "dependencies { api 'g:a' }",
    }

    assert scan(files)["g:a"] == expected


def test_platform_and_plugins_from_catalog(scan: Any) -> None:
    files = {
        "settings.gradle.kts": "",
        "gradle/libs.versions.toml": f"""
            [versions]
            boot = "3.0"
            [libraries]
            bom = "g:bom:1"
            [plugins]
            spring-boot = {{ id = "org.springframework.boot", version.ref = "boot" }}
            management = "{MANAGED}:1"
        """,
        "a/build.gradle.kts": 'dependencies { api(platform(libs.bom)); api("g:b") }',
        "b/build.gradle.kts": "plugins { alias(libs.plugins.spring.boot)\n"
        'alias(libs.plugins.management) }\ndependencies { api("g:a") }',
    }

    found = scan(files)

    assert (found["g:b"], found["g:a"]) == ("1.2", "3.1")


@pytest.mark.parametrize(
    "line, expected",
    [
        ("apply from: 'gradle/versions.gradle'", "5"),
        ('apply from: "$rootDir/gradle/versions.gradle"', "5"),
        ('apply from: "${rootProject.projectDir}/gradle/versions.gradle"', "5"),
        ("apply from: rootProject.file('gradle/versions.gradle')", "5"),
        ('apply(from = "gradle/versions.gradle")', "5"),
        ("apply from: 'https://example.com/versions.gradle'", "$v"),
        ("apply from: '../secret.gradle'", "$v"),
        ("// apply from: 'gradle/versions.gradle'", "$v"),
    ],
)
def test_variables_from_scripts(scan: Any, tmp_path: Path, line: str, expected: str) -> None:
    (tmp_path / "secret.gradle").write_text("ext.v = '6'")
    files = {
        "gradle/versions.gradle": "ext.v = '5'\napply from: 'gradle/versions.gradle'",
        "build.gradle": f'{line}\ndependencies {{ api "g:a:$v" }}',
    }

    assert scan(files)["g:a"] == expected


@pytest.mark.parametrize(
    "text", ["platform(" * 50_000, "id 'a' " * 50_000, "a " * 200_000, "apply from: " * 40_000]
)
def test_crafted_files_are_read_quickly(tmp_path: Path, text: str) -> None:
    path = tmp_path / "build.gradle"
    path.write_text(text)
    start = time.monotonic()

    find_platforms(path, tmp_path, load_variables(path, tmp_path))

    assert time.monotonic() - start < 2


@pytest.mark.parametrize(
    "platforms, configuration, expected",
    [
        ("api platform('g:new:1')", "api", "2.0.0"),
        ("api platform('g:old:1')", "api", "1.0.0"),
        ("api platform('g:old:1')\napi platform('g:new:1')", "api", "2.0.0"),
        ("api enforcedPlatform('g:old:1')", "api", "0.5"),
        ("api enforcedPlatform('g:old:1')\napi enforcedPlatform('g:new:1')", "api", "1.0.0"),
        ("testApi platform('g:new:1')", "api", "1.0.0"),
        ("api platform('g:new:1')", "annotationProcessor", "1.0.0"),
        ("", "api", "1.0.0"),
    ],
)
def test_versions_of_nested_dependencies(
    make_scanner: Any, tmp_path: Path, platforms: str, configuration: str, expected: str
) -> None:
    (tmp_path / "project").mkdir()
    (tmp_path / "project" / "build.gradle").write_text(
        f"dependencies {{ {platforms}\n{configuration} 'g:a:1.0.0' }}"
    )
    versions = {"new": {"g:b": "2.0.0"}, "old": {"g:b": "0.5"}}
    scanner = make_scanner({"a": ["b"], "b": []})
    scanner.pom_service.fetch_managed = lambda _group, name, *_: versions[name]

    found = scanner.scan_project(tmp_path / "project")

    nested = next(item for item in found if item.name == "g:a").dependencies
    assert [(item.name, item.version) for item in nested] == [("g:b", expected)]

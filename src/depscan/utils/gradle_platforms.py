# SPDX-FileCopyrightText: 2025 Marc Jose <marc@hahn-jose.de>
# SPDX-License-Identifier: MIT

"""Finds the platforms (BOMs) that set the versions of dependencies in Gradle builds"""

import re
from pathlib import Path
from typing import NamedTuple

from depscan.utils.data import read_text
from depscan.utils.gradle_variables import (
    BUILD_FILES,
    SETTINGS,
    GradleVariables,
    find_directories,
    is_readable,
    remove_comments,
    simplify_references,
)

_TEXT = r"""['"]([^'"\s]{1,300})['"]"""
# implementation(platform("g:a:1")), api enforcedPlatform(libs.some.bom)
_PLATFORM = re.compile(
    r"(?<![\w.])([\w.]{1,100})(?:[ \t]{1,20}\(?|\()\s{0,50}(platform|enforcedPlatform)"
    rf"\s{{0,20}}\(\s{{0,50}}(?:{_TEXT}|([A-Za-z_][\w.]{{0,200}}))"
)
# dependencyManagement { imports { mavenBom "g:a:1" } }
_MAVEN_BOM = re.compile(rf"\bmavenBom\s{{0,20}}\(?\s{{0,20}}{_TEXT}")
# id("some.plugin") version "1"
_PLUGIN = re.compile(
    rf"\bid\s{{0,20}}\(?\s{{0,20}}{_TEXT}\s{{0,20}}\)?"
    rf"\s{{0,20}}version\s{{0,20}}\(?\s{{0,20}}{_TEXT}"
)
_PLUGIN_ALIAS = re.compile(r"\balias\s{0,20}\(?\s{0,20}([A-Za-z_][\w.]{0,200})")
_SHARED = re.compile(r"\b(?:allprojects|subprojects)\b")

_BOOT = "org.springframework.boot"
_BOOT_GRADLE_PLUGIN = re.compile(rf"{re.escape(_BOOT)}:spring-boot-gradle-plugin:([^'\"\s:]+)")
_DEPENDENCY_MANAGEMENT = "io.spring.dependency-management"


class Platform(NamedTuple):
    """BOM that sets versions"""

    group_id: str
    artifact_id: str
    version: str
    # Name of the configuration, empty if it applies to all
    configuration: str
    # Whether variables of the build replace the properties of the BOM
    uses_properties: bool = False
    # Whether the versions replace higher ones of nested dependencies
    is_enforced: bool = False


def _find_plugins(content: str, variables: GradleVariables) -> dict[str, set[str]]:
    """Find plugins from version catalogs and their versions"""
    result: dict[str, set[str]] = {}
    versioned: list[tuple[str, str]] = _PLUGIN.findall(content)
    for name, version in versioned:
        result.setdefault(name, set()).add(variables.resolve(version))
    aliases: list[str] = _PLUGIN_ALIAS.findall(content)
    for alias in aliases:
        if alias in variables.plugins:
            name, version = variables.plugins[alias]
            result.setdefault(name, set()).add(version)
    boot: list[str] = _BOOT_GRADLE_PLUGIN.findall(content)
    for version in boot:
        result.setdefault(_BOOT, set()).add(variables.resolve(version))
    return result


def _find_declared(content: str, variables: GradleVariables) -> list[Platform]:
    """Find platforms declared in a build file"""
    declared: list[tuple[str, str, bool]] = []
    platforms: list[tuple[str, str, str, str]] = _PLATFORM.findall(content)
    for configuration, kind, text, accessor in platforms:
        is_enforced = kind == "enforcedPlatform"
        if text:
            declared.append((configuration, variables.resolve(text), is_enforced))
        for library in variables.libraries.get(accessor.removesuffix(".get"), []):
            declared.append((configuration, ":".join(library), is_enforced))
    boms: list[str] = _MAVEN_BOM.findall(content)
    declared.extend(("", variables.resolve(text), True) for text in boms)

    result: list[Platform] = []
    for configuration, coordinates, is_enforced in declared:
        parts = coordinates.split(":")
        if len(parts) == 3:
            result.append(
                Platform(
                    parts[0], parts[1], parts[2], configuration, not configuration, is_enforced
                )
            )
    return result


def find_platforms(file_path: Path, root: Path, variables: GradleVariables) -> list[Platform]:
    """
    Find the platforms that apply to a build file

    Args:
        file_path: Path to the build file
        root: Directory of the scanned project; files outside of it are not read
        variables: Values that can be used in the build file

    Returns:
        Platforms with resolved versions, those with unknown versions are left out

    Raises:
        OSError: If a file cannot be read
        ValueError: If a file is too large
    """
    # The file itself and those of the parents, which can configure all modules
    paths = [file_path]
    for directory in find_directories(file_path.parent, root):
        paths.extend(directory / name for name in (*BUILD_FILES, *SETTINGS))

    platforms: list[Platform] = []
    plugins: dict[str, set[str]] = {}
    applied = ""
    visited: set[Path] = set()
    for path in paths:
        if path in visited or not is_readable(path, root):
            continue
        content = simplify_references(remove_comments(read_text(path)))
        found = _find_plugins(content, variables)
        for name, versions in found.items():
            plugins.setdefault(name, set()).update(versions)
        visited.add(path)
        if path == file_path or _SHARED.search(content):
            platforms.extend(_find_declared(content, variables))
            applied += "\n".join((content, *found, ""))

    # The plugin of Spring Boot sets the versions together with this one, or on request
    boot = _get_only(plugins.get(_BOOT, set()))
    is_managed = _DEPENDENCY_MANAGEMENT in applied and _BOOT in applied
    if boot and (is_managed or "SpringBootPlugin.BOM_COORDINATES" in applied):
        platforms.append(
            Platform(_BOOT, "spring-boot-dependencies", boot, "", is_managed, is_managed)
        )
    return [
        platform
        for platform in platforms
        if "$" not in f"{platform.group_id}{platform.artifact_id}{platform.version}"
    ]


def _get_only(values: set[str]) -> str | None:
    """Get the value if there is exactly one"""
    return next(iter(values)) if len(values) == 1 else None

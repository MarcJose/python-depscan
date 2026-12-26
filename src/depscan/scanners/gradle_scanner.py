# SPDX-FileCopyrightText: 2025 Marc Jose <marc@hahn-jose.de>
# SPDX-License-Identifier: MIT

"""
Scanner for Java/Gradle dependencies.

This module implements the scanner for build.gradle and build.gradle.kts files in Gradle projects,
extracting dependencies and their versions for further analysis.
"""

import re
from pathlib import Path
from typing import NamedTuple

from depscan.config import Config
from depscan.exceptions import ParseError
from depscan.models.dependency import Dependency, ProjectType, Scope
from depscan.scanners.base_scanner import BaseScanner
from depscan.services.clone_service import CloneService
from depscan.services.license_service import LicenseService
from depscan.services.lock_files import LockFile, find_gradle_lock
from depscan.utils.data import read_text
from depscan.utils.gradle_platforms import Platform, find_platforms
from depscan.utils.gradle_variables import (
    GradleVariables,
    Library,
    load_variables,
    remove_comments,
    simplify_references,
)
from depscan.utils.gradle_version import is_higher
from depscan.utils.logger import Logger
from depscan.utils.paths import is_accessible

# "group:artifact:version", where the version can be missing if a platform or plugin sets it
_COORDINATES = r"""['"][^:'"\s/]+:[^:'"\s/]+(?::[^'"\s]*)?['"]"""

# Configuration, separated from its arguments by a space or parenthesis. The lengths are limited,
# because the text comes from foreign files and unlimited repetitions can be very slow
_START = r"(?<![\w.])([\w.]{1,100})(?:[ \t]{1,20}\(?|\()\s{0,50}"

# implementation "g:a:1", "g:b:2" and implementation(platform("g:a:1"))
_STRING_NOTATION = re.compile(
    rf"{_START}(?:\w{{1,50}}[ \t]{{0,20}}\(?\s{{0,50}})?"
    rf"({_COORDINATES}(?:\s{{0,50}},\s{{0,50}}{_COORDINATES})*)"
)

# implementation group: "g", name: "a", version: "1" and implementation(group = "g", name = "a")
_MAP_NOTATION = re.compile(
    _START + r"""group\s*[:=]\s*['"]([^'"]+)['"]\s*,\s*"""
    r"""(?:name|artifact)\s*[:=]\s*['"]([^'"]+)['"]"""
    r"""(?:\s*,\s*version\s*[:=]\s*(?:['"]([^'"]+)['"]|([A-Za-z_][\w.]{0,100})))?"""
)

# "g:a:" + version
_CONCATENATION = re.compile(
    r"""(['"][^:'"\s/]{1,200}:[^:'"\s/]{1,200}:)['"]\s{0,20}\+\s{0,20}([A-Za-z_][\w.]{0,100})"""
)

# Other text with one colon, such as task paths, must not be mistaken for a dependency
_CONFIGURATION = re.compile(
    r"(implementation|api|only|classpath|compile|runtime|processor|provided|kapt\w*|ksp\w*)$",
    re.IGNORECASE,
)


class Declaration(NamedTuple):
    """Dependency declared in a build file"""

    configuration: str
    group_id: str
    artifact_id: str
    version: str


def _find_catalog_entries(content: str, variables: GradleVariables) -> list[Declaration]:
    """Find dependencies from version catalogs, such as implementation(libs.some.library)"""
    catalogs = {accessor.partition(".")[0] for accessor in variables.libraries} | {"libs"}
    accessor = rf"(?:{'|'.join(map(re.escape, sorted(catalogs)))})\.[\w.]{{1,200}}"
    pattern = re.compile(
        rf"{_START}(?:\w{{1,50}}[ \t]{{0,20}}\(\s{{0,50}})?"
        rf"({accessor}(?:\s{{0,50}},\s{{0,50}}{accessor}){{0,100}})"
    )
    result: list[Declaration] = []
    found: list[tuple[str, str]] = pattern.findall(content)
    for configuration, accessors in found:
        if not _CONFIGURATION.search(configuration):
            continue
        for name in accessors.split(","):
            name = name.strip().removesuffix(".get")
            entries = variables.libraries.get(name)
            if entries is None:
                # Report it, because it would be missing otherwise
                entries = [Library("unknown", name, "unknown")]
            result.extend(Declaration(configuration, *entry) for entry in entries)
    return result


def _find_declarations(content: str, variables: GradleVariables) -> list[Declaration]:
    """
    Find the dependencies in a build file, written in Groovy or Kotlin

    Build files are programs, so this can only cover the common notations. Modules of the same
    build (project(":module")) are not third-party dependencies and have their own build files.

    Args:
        content: Content of the build file
        variables: Values that can be used in the build file

    Returns:
        Declared dependencies, with version "unknown" if it is not in the build file
    """
    content = _CONCATENATION.sub(r"\1${\2}'", simplify_references(remove_comments(content)))
    result = _find_catalog_entries(content, variables)

    strings: list[tuple[str, str]] = _STRING_NOTATION.findall(content)
    for configuration, coordinates in strings:
        quoted: list[str] = re.findall(_COORDINATES, coordinates)
        for text in quoted:
            coordinates = variables.resolve(text.strip("'\""))
            group_id, artifact_id, *rest = [*coordinates.split(":"), ""][:3]
            if text.count(":") > 1 or _CONFIGURATION.search(configuration):
                # Classifier and file type are not part of the version: 1.0:sources, 1.0@aar
                version = rest[0].partition("@")[0]
                result.append(
                    Declaration(configuration, group_id, artifact_id, version or "unknown")
                )

    maps: list[tuple[str, str, str, str, str]] = _MAP_NOTATION.findall(content)
    for configuration, group_id, artifact_id, version, variable in maps:
        if version or variable or _CONFIGURATION.search(configuration):
            version = version or (f"${{{variable}}}" if variable else "unknown")
            values = [variables.resolve(value) for value in (group_id, artifact_id, version)]
            result.append(Declaration(configuration, *values))
    return result


def _configuration_scope(configuration: str) -> Scope:
    """Map a Gradle configuration such as "testImplementation" to a scope"""
    name = configuration.lower()
    if name.startswith("test") or "Test" in configuration:
        return Scope.DEV
    if name.endswith("compileonly") or name.startswith("provided"):
        return Scope.PROVIDED
    if (
        name == "classpath"
        or name.endswith("annotationprocessor")
        or name.startswith(("kapt", "ksp"))
    ):
        return Scope.BUILD
    return Scope.RUNTIME


# maven { url = uri("https://example.com") } and maven("https://example.com")
_REPOSITORY = re.compile(r"""\bmaven\s{0,20}[({]([^}]{0,500})""")
_REPOSITORY_URL = re.compile(r"""['"]([^'"\s]{1,300})['"]""")
_LOCAL_REPOSITORY = re.compile(r"\b(?:mavenLocal\s{0,20}\(|(?:flatDir|ivy)\s{0,20}[({])")
# The group is missing if a text has no end. Texts are read only once, even without end
_STRING = re.compile(
    r'''"""(?:(?!""")[\s\S])*+(?P<a>""")?|"(?:\\.|[^"\\\n])*+(?P<b>")?|'''
    + r"""'''(?:(?!''')[\s\S])*+(?P<c>''')?|'(?:\\.|[^'\\\n])*+(?P<d>')?"""
)
# Other expressions than ${name} can contain braces and further texts
_EXPRESSION = re.compile(r"\$\{(?![\w.]{1,200}\})")
_PUBLISHING = re.compile(r"\bpublishing\s{0,20}\{")


def _blank_strings(content: str) -> str | None:
    """Replace texts by spaces, returning None if it is not certain where they start and end"""
    if _EXPRESSION.search(content):
        return None
    parts: list[str] = []
    position = 0
    for match in _STRING.finditer(content):
        if match.lastgroup is None:
            return None
        parts.extend((content[position : match.start()], " " * (match.end() - match.start())))
        position = match.end()
    code = "".join(parts) + content[position:]
    # A slash can start a text or a regular expression
    return None if "/" in code else code


def _remove_publishing(content: str) -> str:
    """
    Remove the repositories to which the project itself is published

    Args:
        content: Content without comments

    Returns:
        Content, which is unchanged if the end of a block is not certain
    """
    # Braces in texts do not belong to the structure
    code = _blank_strings(content)
    if code is None:
        return content
    parts: list[str] = []
    position = 0
    match = _PUBLISHING.search(code)
    while match:
        depth, end = 1, match.end()
        while depth and end < len(code):
            depth += {"{": 1, "}": -1}.get(code[end], 0)
            end += 1
        if depth:
            return content
        parts.append(content[position : match.start()])
        position = end
        match = _PUBLISHING.search(code, end)
    return "".join(parts) + content[position:]


def _find_repositories(content: str, variables: GradleVariables) -> list[str]:
    """
    Find the repositories from which a build file loads artifacts

    Args:
        content: Content of a build file or settings.gradle
        variables: Values that can be used in the file

    Returns:
        URLs, which are empty for local or unknown repositories. Names such as mavenCentral() are
        left out
    """
    content = _remove_publishing(remove_comments(content))
    result = [""] if _LOCAL_REPOSITORY.search(content) else []
    blocks: list[str] = _REPOSITORY.findall(content)
    for block in blocks:
        urls: list[str] = _REPOSITORY_URL.findall(block)
        found = [variables.resolve(url) for url in urls if "://" in url or "$" in url]
        result.extend(found or [""])
    return result


class GradleScanner(BaseScanner):
    """Scanner for Gradle project dependencies"""

    def __init__(
        self,
        license_service: LicenseService,
        clone_service: CloneService,
        config: Config | None = None,
        logger: Logger | None = None,
    ) -> None:
        self.license_service = license_service
        self.clone_service = clone_service
        self.config = config
        self.logger = logger or Logger()

    def can_handle(self, file_path: Path) -> bool:
        """
        Determine if this scanner can handle the given file

        Args:
            file_path: Path to the project file

        Returns:
            True if this scanner can handle the file, False otherwise
        """
        filename = file_path.name
        return filename.endswith(".gradle") or filename.endswith(".gradle.kts")

    def find_lock_file(self, file_path: Path) -> LockFile | None:
        """Find the lock file that belongs to a project file"""
        return find_gradle_lock(file_path)

    def uses_other_registry(self, file_path: Path) -> bool:
        """Check whether the build uses repositories that are not queried"""
        root = self.root or file_path.parent
        settings = self.license_service.pom_service.settings
        directory = file_path.resolve().parent
        paths = [file_path]
        for parent in (directory, *directory.parents):
            if parent.is_relative_to(root.resolve()):
                names = (
                    "settings.gradle",
                    "settings.gradle.kts",
                    "build.gradle",
                    "build.gradle.kts",
                )
                paths.extend(parent / name for name in names)
        try:
            variables = load_variables(file_path, root)
            for path in paths:
                if path.is_file() and not is_accessible(path, file_path, root):
                    return True
                content = read_text(path) if path.is_file() else ""
                repositories = _find_repositories(content, variables)
                if not all(settings.is_maven_queried(url) for url in repositories):
                    return True
        except (OSError, ValueError) as e:
            raise ParseError(f"Could not read {file_path}: {e}") from e
        return False

    def _find_nested_versions(self, file_path: Path, is_enforced: bool) -> dict[str, str]:
        """Get the versions that platforms set for the dependencies of the product"""
        try:
            variables = load_variables(file_path, self.root or file_path.parent)
            platforms = find_platforms(file_path, self.root or file_path.parent, variables)
        except (OSError, ValueError) as e:
            raise ParseError(f"Could not read {file_path}: {e}") from e
        result: dict[str, str] = {}
        ambiguous: set[str] = set()
        for platform in platforms:
            if (
                platform.is_enforced != is_enforced
                or _configuration_scope(platform.configuration) is not Scope.RUNTIME
            ):
                continue
            for name, version in self._fetch_managed(platform, variables).items():
                known = result.get(name, version)
                if known != version and is_enforced:
                    ambiguous.add(name)
                elif is_higher(version, known) or name not in result:
                    result[name] = version
        return {name: version for name, version in result.items() if name not in ambiguous}

    def managed_versions(self, file_path: Path) -> dict[str, str]:
        """Get the versions of enforced platforms and the plugin for dependency management"""
        return self._find_nested_versions(file_path, True)

    def minimum_versions(self, file_path: Path) -> dict[str, str]:
        """Get the versions of other platforms, which do not replace higher ones"""
        return self._find_nested_versions(file_path, False)

    def _fetch_managed(self, platform: Platform, variables: GradleVariables) -> dict[str, str]:
        """Get the versions set by a platform"""
        return self.license_service.pom_service.fetch_managed(
            platform.group_id,
            platform.artifact_id,
            platform.version,
            variables.get_versions() if platform.uses_properties else {},
        )

    def _find_managed(
        self, file_path: Path, variables: GradleVariables
    ) -> list[tuple[Scope, dict[str, str]]]:
        """Get the versions set by platforms, with the scopes to which they apply"""
        result: list[tuple[Scope, dict[str, str]]] = []
        for platform in find_platforms(file_path, self.root or file_path.parent, variables):
            versions = self._fetch_managed(platform, variables)
            result.append((_configuration_scope(platform.configuration), versions))
        return result

    def _select_managed(
        self, name: str, scope: Scope, managed: list[tuple[Scope, dict[str, str]]]
    ) -> str:
        """Get the version of a dependency that is set by platforms, "unknown" if not definite"""
        found = {
            versions[name]
            for platform_scope, versions in managed
            if name in versions and (platform_scope is not Scope.DEV or scope is Scope.DEV)
        }
        if len(found) > 1:
            self.logger.warning(f"Several platforms set the version of {name}: {sorted(found)}")
        return next(iter(found)) if len(found) == 1 else "unknown"

    def scan(
        self,
        file_path: Path,
        scanned_deps: dict[Dependency, Dependency] | None = None,
        lock: LockFile | None = None,
        published: bool = False,
    ) -> list[Dependency]:
        """
        Scan a Gradle build file for dependencies

        Args:
            file_path: Path to the Gradle build file
            scanned_deps: Dependencies already scanned, used to reuse their metadata
            lock: Lock file with the exact versions of the project
            published: Whether the file belongs to a published package

        Returns:
            List of dependencies found in the project file
        """
        if scanned_deps is None:
            scanned_deps = {}

        skip_dev = published or bool(self.config and self.config.skip_dev_dependencies)

        result: list[Dependency] = []

        try:
            self.logger.debug(f"Scanning Gradle file at {file_path}")
            variables = load_variables(file_path, self.root or file_path.parent)
            declared = _find_declarations(read_text(file_path), variables)
            managed: list[tuple[Scope, dict[str, str]]] | None = None
            self.logger.info(f"Found {len(declared)} dependencies in {file_path}")

            for configuration, group_id, artifact_id, version in declared:
                dep_name = f"{group_id}:{artifact_id}"

                # Skip dev dependencies if configured to do so
                scope = _configuration_scope(configuration)
                if skip_dev and scope is Scope.DEV:
                    self.logger.debug(f"Skipping dev dependency: {dep_name}@{version}")
                    continue

                if lock:
                    version = lock.direct(dep_name, version) or version
                if version == "unknown":
                    if managed is None:
                        managed = self._find_managed(file_path, variables)
                    version = self._select_managed(dep_name, scope, managed)
                if "$" in dep_name + version:
                    self.logger.warning(f"Unresolved variable: {dep_name}:{version}")

                dependency = Dependency(
                    name=dep_name, version=version, project_type=ProjectType.GRADLE, scope=scope
                )

                # Reuse metadata if already scanned
                if self._reuse_scanned(dependency, scanned_deps, result):
                    self.logger.debug(f"Reusing already scanned dependency: {dep_name}@{version}")
                    continue

                dependency.repository_url = self.license_service.get_repository_maven(
                    group_id, artifact_id, version
                )
                dependency.licenses = self.license_service.get_licenses_maven(
                    group_id, artifact_id, version
                )
                result.append(dependency)
                self.logger.debug(f"Added dependency: {dep_name}@{version}")

        except Exception as e:
            raise ParseError(f"Could not read {file_path}: {e}") from e

        return result

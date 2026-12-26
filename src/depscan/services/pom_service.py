# SPDX-FileCopyrightText: 2025 Marc Jose <marc@hahn-jose.de>
# SPDX-License-Identifier: MIT

"""
Service for evaluating Maven POM files.

A POM inherits properties, dependencies, managed versions and licenses from its parents and can
import managed versions from other POMs (BOMs). This module loads these POMs, from disk or from
Maven Central, and combines them into an effective POM.
"""

import re
import xml.etree.ElementTree as ET
from dataclasses import dataclass, field, replace
from pathlib import Path
from re import Match

import requests

from depscan.models.dependency import License
from depscan.services.registry_settings import RegistrySettings
from depscan.utils.http_client import HttpClient
from depscan.utils.logger import Logger
from depscan.utils.paths import is_accessible, is_relative
from depscan.utils.urls import strip_credentials
from depscan.utils.xml import find_text, parse_xml

COORDINATE = re.compile(r"[A-Za-z0-9_][A-Za-z0-9_.+-]*")
PROPERTY = re.compile(r"\$\{([^}]+)\}")
MAX_VALUE_LENGTH = 2000
MAX_PARENTS = 20
# Timestamp and number of a build, which is in the directory of the snapshot
_SNAPSHOT_BUILD = re.compile(r"-\d{8}\.\d{6}-\d{1,9}$", re.ASCII)

# Group ID, artifact ID, type, classifier
DependencyKey = tuple[str, str, str, str]


@dataclass
class PomDependency:
    """Dependency declared in a POM; values are None if neither declared nor managed"""

    group_id: str
    artifact_id: str
    version: str | None
    scope: str | None
    optional: bool


@dataclass
class EffectivePom:
    """POM combined with everything it inherits and imports"""

    dependencies: list[PomDependency] = field(default_factory=list)
    managed: dict[DependencyKey, PomDependency] = field(default_factory=dict)
    licenses: list[License] = field(default_factory=list)
    version: str | None = None
    url: str | None = None  # Repository or website
    repositories: list[str] = field(default_factory=list)  # URLs from which artifacts are loaded


def are_valid_coordinates(*parts: str) -> bool:
    """
    Check that Maven coordinates can be used in paths and URLs

    They come from foreign files, so they could contain path separators or "..".

    Args:
        parts: Group ID, artifact ID and version

    Returns:
        True if all parts are valid
    """
    return all(COORDINATE.fullmatch(part) for part in parts)


class PomService:
    """Service for loading effective POMs"""

    def __init__(
        self,
        logger: Logger | None = None,
        http: HttpClient | None = None,
        settings: RegistrySettings | None = None,
    ) -> None:
        """
        Initialize the POM service

        Args:
            logger: Logger instance
            http: HTTP client
            settings: Private repositories
        """
        self.logger = logger or Logger()
        self.http = http or HttpClient(logger=self.logger)
        # Directory of the scanned project, None to read parent POMs from any directory
        self.root: Path | None = None
        self.settings = settings or RegistrySettings()
        self._raw: dict[str, ET.Element | None] = {}
        self._snapshots: dict[str, ET.Element | None] = {}
        self._effective: dict[str, EffectivePom | None] = {}

    def load(
        self, file_path: Path, all_profiles: bool = False, published: bool = False
    ) -> EffectivePom:
        """
        Load the effective POM of a local file

        Args:
            file_path: Path to the POM file
            all_profiles: Whether to add the dependencies of profiles that are not active by
                default, as optional ones. It depends on the build which of them are used
            published: Whether the file was downloaded. Its parents are not searched on disk then

        Returns:
            Effective POM
        """
        path = None if published else file_path
        return self._evaluate(parse_xml(file_path.read_bytes()), path, all_profiles)

    def fetch(self, group_id: str, artifact_id: str, version: str) -> EffectivePom | None:
        """
        Load the effective POM of an artifact from Maven Central

        Args:
            group_id: Group ID of the artifact
            artifact_id: Artifact ID of the artifact
            version: Version of the artifact

        Returns:
            Effective POM or None if it is not available
        """
        key = f"{group_id}:{artifact_id}:{version}"
        if key not in self._effective:
            self._effective[key] = None  # Ends cyclic BOM imports
            root = self._fetch_raw(group_id, artifact_id, version)
            if root is not None:
                self._effective[key] = self._evaluate(root, None)
        return self._effective[key]

    def fetch_managed(
        self, group_id: str, artifact_id: str, version: str, overrides: dict[str, str]
    ) -> dict[str, str]:
        """
        Get the versions that a BOM sets

        Args:
            group_id: Group ID of the BOM
            artifact_id: Artifact ID of the BOM
            version: Version of the BOM
            overrides: Values that replace properties with the same name in the BOM

        Returns:
            Versions by name (group:artifact), empty if the BOM is not available
        """
        pom = self.fetch(group_id, artifact_id, version)
        root = self._fetch_raw(group_id, artifact_id, version)
        if pom is not None and root is not None and overrides:
            pom = self._evaluate(root, None, overrides=overrides)
        return {
            f"{item.group_id}:{item.artifact_id}": item.version
            for item in (pom.managed.values() if pom else ())
            if item.version and "$" not in item.version
        }

    def download(
        self, group_id: str, artifact_id: str, version: str, extension: str
    ) -> requests.Response | None:
        """
        Download a file of an artifact from the first repository that contains it

        Args:
            group_id: Group ID of the artifact
            artifact_id: Artifact ID of the artifact
            version: Version of the artifact
            extension: Type of the file, "pom" or "jar"

        Returns:
            Response or None if the artifact is not published

        Raises:
            requests.RequestException: If a repository cannot be read. The others are not used
                then, because they can contain a different artifact with the same name
        """
        if not are_valid_coordinates(group_id, artifact_id, version):
            return None
        base = _SNAPSHOT_BUILD.sub("-SNAPSHOT", version)
        path = f"{group_id.replace('.', '/')}/{artifact_id}/{base}"
        for url in self.settings.find_maven(group_id):
            build = version
            if version.endswith("-SNAPSHOT"):
                build = self._find_snapshot(f"{url}/{path}", version, extension)
            response = self.http.get(f"{url}/{path}/{artifact_id}-{build}.{extension}")
            if response.status_code != 404:
                response.raise_for_status()
                return response
        return None

    def _find_snapshot(self, url: str, version: str, extension: str) -> str:
        """Find the newest build of a snapshot, or the version itself if there are no builds"""
        if url not in self._snapshots:
            response = self.http.get(f"{url}/maven-metadata.xml")
            metadata: ET.Element | None = None
            if response.status_code != 404:
                response.raise_for_status()
                try:
                    metadata = parse_xml(response.content)
                except ET.ParseError as e:
                    raise requests.RequestException(f"invalid metadata in {url}: {e}") from e
            self._snapshots[url] = metadata
        metadata = self._snapshots[url]
        if metadata is None:
            return version
        base = version.removesuffix("SNAPSHOT")
        build = ""
        for node in metadata.findall("versioning/snapshotVersions/snapshotVersion"):
            if find_text(node, "extension") == extension and not find_text(node, "classifier"):
                build = find_text(node, "value") or ""
        snapshot = metadata.find("versioning/snapshot")
        if not build and snapshot is not None:
            timestamp = find_text(snapshot, "timestamp")
            build = f"{base}{timestamp}-{find_text(snapshot, 'buildNumber')}"
        is_valid = build.startswith(base) and _SNAPSHOT_BUILD.search(build)
        return build if is_valid and are_valid_coordinates(build) else version

    def _fetch_raw(self, group_id: str, artifact_id: str, version: str) -> ET.Element | None:
        """Download and parse a single POM, returning None if it is not available"""
        key = f"{group_id}:{artifact_id}:{version}"
        if key in self._raw:
            return self._raw[key]

        self._raw[key] = None
        if not are_valid_coordinates(group_id, artifact_id, version):
            self.logger.warning(f"Cannot load POM with unresolved coordinates: {key}")
            return None

        try:
            response = self.download(group_id, artifact_id, version, "pom")
            if response is None:
                self.logger.warning(f"POM is not published: {key}")
                return None
            self._raw[key] = parse_xml(response.content)
        except (requests.RequestException, ET.ParseError) as e:
            self.logger.warning(f"Could not load POM {key}: {e}")
        return self._raw[key]

    def _find_parent(
        self, root: ET.Element, file_path: Path | None
    ) -> tuple[ET.Element | None, Path | None]:
        """Find the parent POM on disk or in Maven Central, with its path if on disk"""
        parent = root.find("parent")
        if parent is None:
            return None, None

        group_id = find_text(parent, "groupId") or ""
        artifact_id = find_text(parent, "artifactId") or ""
        version = find_text(parent, "version") or ""

        # An empty <relativePath/> explicitly disables the lookup on disk
        relative = parent.findtext("relativePath", "../pom.xml").strip()
        if file_path is not None and relative and is_relative(relative):
            candidate = file_path.parent / relative
            if candidate.is_dir():
                candidate = candidate / "pom.xml"
            if candidate.is_file() and is_accessible(candidate, file_path, self.root):
                try:
                    local = parse_xml(candidate.read_bytes())
                    local_version = find_text(local, "version") or find_text(
                        local, "parent/version"
                    )
                    if find_text(local, "artifactId") == artifact_id and (
                        local_version == version or "${" in version
                    ):
                        return local, candidate
                except ET.ParseError as e:
                    self.logger.warning(f"Could not parse parent POM {candidate}: {e}")

        return self._fetch_raw(group_id, artifact_id, version), None

    def _evaluate(
        self,
        root: ET.Element,
        file_path: Path | None,
        all_profiles: bool = False,
        overrides: dict[str, str] | None = None,
    ) -> EffectivePom:
        """Combine a POM with its parents and imported BOMs"""
        # The POM itself followed by its parents, so the first definition found wins. Profiles
        # have the same structure as a POM and take precedence over it
        chain: list[ET.Element] = []
        inactive: list[ET.Element] = []
        parent: ET.Element | None = root
        path = file_path
        for _ in range(MAX_PARENTS):
            if parent is None:
                break
            for profile in parent.findall("profiles/profile"):
                if find_text(profile, "activation/activeByDefault") == "true":
                    chain.append(profile)
                elif all_profiles and path is not None:
                    inactive.append(profile)
            chain.append(parent)
            parent, path = self._find_parent(parent, path)

        properties = self._collect_properties(root, chain)
        for name, value in (overrides or {}).items():
            if name in properties:
                properties[name] = value
        pom = EffectivePom(version=self._resolve("${project.version}", properties))
        self._add_managed(pom, chain, properties)
        declared = self._read_dependencies(chain, properties, pom.managed)
        pom.dependencies = list(declared.values())
        for profile in inactive:
            self._add_profile(pom, profile, properties)
        self._add_metadata(pom, [*chain, *inactive], properties)
        return pom

    def _add_managed(
        self, pom: EffectivePom, chain: list[ET.Element], properties: dict[str, str]
    ) -> None:
        """Add managed versions, including those of imported BOMs"""
        imports: list[PomDependency] = []
        for element in chain:
            for node in element.findall("dependencyManagement/dependencies/dependency"):
                key, managed = self._read_dependency(node, properties)
                if managed.scope == "import":
                    imports.append(managed)
                else:
                    pom.managed.setdefault(key, managed)
        for bom in imports:
            imported = self.fetch(bom.group_id, bom.artifact_id, bom.version or "")
            if imported is not None:
                for key, managed in imported.managed.items():
                    pom.managed.setdefault(key, managed)

    def _read_dependencies(
        self,
        chain: list[ET.Element],
        properties: dict[str, str],
        managed: dict[DependencyKey, PomDependency],
    ) -> dict[DependencyKey, PomDependency]:
        """Read dependencies and complete them with the managed versions"""
        declared: dict[DependencyKey, PomDependency] = {}
        for element in chain:
            for node in element.findall("dependencies/dependency"):
                key, dependency = self._read_dependency(node, properties)
                if key in declared:
                    continue
                default = managed.get(key)
                if default is not None:
                    dependency = replace(
                        dependency,
                        version=dependency.version or default.version,
                        scope=dependency.scope or default.scope,
                        optional=dependency.optional or default.optional,
                    )
                declared[key] = dependency
        return declared

    def _add_profile(
        self, pom: EffectivePom, profile: ET.Element, properties: dict[str, str]
    ) -> None:
        """Add the dependencies of a profile, except for those that are always used"""
        properties = dict(properties)
        for node in profile.findall("properties/*"):
            properties[node.tag] = (node.text or "").strip()
        own = EffectivePom()
        self._add_managed(own, [profile], properties)
        managed = {**pom.managed, **own.managed}
        for dependency in self._read_dependencies([profile], properties, managed).values():
            dependency = replace(dependency, optional=True)
            known = [(d.group_id, d.artifact_id, d.version) for d in pom.dependencies]
            key = (dependency.group_id, dependency.artifact_id, dependency.version)
            if key not in known:
                pom.dependencies.append(dependency)

    def _add_metadata(
        self, pom: EffectivePom, chain: list[ET.Element], properties: dict[str, str]
    ) -> None:
        """Add licenses and URL of the first POM that contains them"""
        for element in chain:
            for node in element.findall("repositories/repository"):
                if find_text(node, "releases/enabled") != "false":
                    pom.repositories.append(self._resolve(find_text(node, "url") or "", properties))

        for path in ("scm/url", "url"):
            urls = [self._resolve(find_text(element, path) or "", properties) for element in chain]
            valid = [url for url in urls if url and "${" not in url]
            if valid:
                pom.url = strip_credentials(valid[0])
                break

        for element in chain:
            for node in element.findall("licenses/license"):
                url = find_text(node, "url")
                name = find_text(node, "name") or url
                if name:
                    pom.licenses.append(License(name=self._resolve(name, properties), url=url))
            if pom.licenses:
                break

    @staticmethod
    def _collect_properties(root: ET.Element, chain: list[ET.Element]) -> dict[str, str]:
        """Collect the properties visible in the first POM of an inheritance chain"""
        properties: dict[str, str] = {}
        for element in reversed(chain):
            for node in element.findall("properties/*"):
                properties[node.tag] = (node.text or "").strip()

        for name in ("groupId", "artifactId", "version"):
            inherited = find_text(root, f"parent/{name}")
            own = find_text(root, name) or inherited
            for prefix in ("project", "pom"):
                if own:
                    properties[f"{prefix}.{name}"] = own
                if inherited:
                    properties[f"{prefix}.parent.{name}"] = inherited
        return properties

    def _resolve(self, value: str, properties: dict[str, str]) -> str:
        """
        Replace property references, which may refer to further properties

        Values that would grow too long stay unresolved: nested references in a crafted POM
        could otherwise expand exponentially.
        """

        def replacement(match: Match[str]) -> str:
            reference: str = match.group(0)
            name: str = match.group(1)
            return properties.get(name, reference)

        original = value
        for _ in range(10):
            names: list[str] = PROPERTY.findall(value)
            if not names:
                break
            if len(value) + sum(len(properties.get(n, "")) for n in names) > MAX_VALUE_LENGTH:
                return original
            resolved = PROPERTY.sub(replacement, value)
            if resolved == value:
                break
            value = resolved
        return value

    def _read_dependency(
        self, node: ET.Element, properties: dict[str, str]
    ) -> tuple[DependencyKey, PomDependency]:
        """Read a <dependency> element"""

        def read(name: str) -> str | None:
            text = find_text(node, name)
            return self._resolve(text, properties) if text else None

        group_id = read("groupId") or ""
        artifact_id = read("artifactId") or ""
        dependency = PomDependency(
            group_id=group_id,
            artifact_id=artifact_id,
            version=read("version"),
            scope=read("scope"),
            optional=read("optional") == "true",
        )
        return (group_id, artifact_id, read("type") or "jar", read("classifier") or ""), dependency

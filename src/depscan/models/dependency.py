# SPDX-FileCopyrightText: 2025 Marc Jose <marc@hahn-jose.de>
# SPDX-License-Identifier: MIT

"""
Data models for dependencies and licenses.

This module defines the core data structures used throughout the application to represent
dependencies, their relationships, and associated license information.
"""

from dataclasses import dataclass, field
from enum import Enum


class ProjectType(Enum):
    """
    Enumeration of supported project types/package ecosystems.

    This enum defines the different package ecosystems that can be scanned
    by the dependency scanner, including NPM (JavaScript), Cargo (Rust),
    Maven, Gradle (both Java), Python, NuGet (.NET)
    and Composer (PHP).
    """

    NPM = "npm"
    CARGO = "cargo"
    MAVEN = "maven"
    GRADLE = "gradle"
    PYTHON = "python"
    NUGET = "nuget"
    COMPOSER = "composer"


class Scope(Enum):
    """
    Purpose for which a dependency is needed by the project or package that declares it.

    The members are ordered by relevance: if a dependency is declared several times in one
    file, the first matching scope wins.
    """

    RUNTIME = "runtime"
    OPTIONAL = "optional"
    PROVIDED = "provided"
    BUILD = "build"
    DEV = "dev"

    def is_more_relevant_than(self, other: "Scope") -> bool:
        """Check whether this scope takes precedence over another one"""
        order = list(Scope)
        return order.index(self) < order.index(other)


class LicenseSource(Enum):
    """Origin of license information, which determines how reliable it is."""

    DECLARED = "declared"  # Published for this version, or for the version chosen for a range
    DETECTED = "detected"  # Recognized from a license file in the package
    OTHER_VERSION = "other_version"  # Published for a different version of the package
    INFERRED = "inferred"  # Guessed, for example from a related package
    UNKNOWN = "unknown"  # No license information found


class Severity(Enum):
    """Severity of a vulnerability, in ascending order."""

    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"
    UNKNOWN = "unknown"  # Could be severe, so it comes last

    def get_rank(self) -> int:
        """Position of the severity from harmless to severe"""
        return list(Severity).index(self)


@dataclass
class Vulnerability:
    """
    Known vulnerability of a package version.

    Attributes:
        id: ID in the OSV database, for example of a GitHub advisory
        severity: Severity
        aliases: Other IDs such as CVE numbers
        summary: Short description
        fixed_versions: Versions that contain a fix
    """

    id: str
    severity: Severity
    aliases: list[str] = field(default_factory=list)
    summary: str = ""
    fixed_versions: list[str] = field(default_factory=list)

    def sort_key(self) -> tuple[int, str]:
        """Get a key that sorts the most severe vulnerabilities first"""
        return -self.severity.get_rank(), self.id


@dataclass
class License:
    """
    Represents a software license associated with a dependency.

    This class stores information about a license, including its name,
    URL (if available), and SPDX identifier (if available). It is used
    to track the licensing information for dependencies.

    Attributes:
        name: The name of the license or an SPDX expression (for example, "MIT OR Apache-2.0")
        url: Optional URL to the license text or more information
        spdx_id: Optional SPDX identifier or expression
        source: Where the information comes from
    """

    name: str
    url: str | None = None
    spdx_id: str | None = None
    source: LicenseSource = LicenseSource.DECLARED


@dataclass
class Dependency:
    """
    Represents a software dependency with its metadata.

    This class is the core data structure for tracking dependencies,
    their versions, license information, and nested dependencies.
    It supports building a dependency tree through the recursive
    'dependencies' field.

    Equality and hash only consider name, version and project type, so a dependency
    stays findable in sets and dictionaries while its metadata is being filled in.

    Attributes:
        name: The name of the dependency
        version: The version of the dependency
        project_type: The type of project/ecosystem this dependency belongs to
        repository_url: Optional URL to the dependency's source repository
        licenses: List of License objects associated with this dependency. How several
            licenses relate (all or any of them) is not specified by the registry
        dependencies: List of nested dependencies (dependencies of this dependency)
        scope: Scope in which the direct parent declares this dependency
        vulnerabilities: Known vulnerabilities, None if the package has not been checked
    """

    name: str
    version: str
    project_type: ProjectType
    repository_url: str | None = field(default=None, compare=False)
    licenses: list[License] = field(default_factory=list, compare=False)
    dependencies: list["Dependency"] = field(default_factory=list, compare=False)
    scope: Scope = field(default=Scope.RUNTIME, compare=False)
    vulnerabilities: list[Vulnerability] | None = field(default=None, compare=False)

    def __hash__(self) -> int:
        """
        Generate a hash value for this dependency.

        This allows Dependency objects to be used in sets and as dictionary keys.
        Dependencies are considered identical if they have the same name, version,
        and project type.

        Returns:
            Integer hash value based on name, version, and project type
        """
        return hash((self.name, self.version, self.project_type))

    def as_reference(self, scope: Scope) -> "Dependency":
        """
        Create a copy with the same metadata but without nested dependencies.

        Used when a dependency occurs again in the tree: it is listed, but not
        expanded a second time, which keeps the tree finite for cyclic dependencies.

        Args:
            scope: Scope of the new occurrence

        Returns:
            Copy of this dependency without nested dependencies
        """
        return Dependency(
            name=self.name,
            version=self.version,
            project_type=self.project_type,
            repository_url=self.repository_url,
            licenses=list(self.licenses),
            scope=scope,
        )

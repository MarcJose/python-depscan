# SPDX-FileCopyrightText: 2025 Marc Jose <marc@hahn-jose.de>
# SPDX-License-Identifier: MIT

"""
Common interface of package registries whose metadata contains licenses and dependencies.

Packages from these registries do not have to be downloaded to find their dependencies.
"""

from abc import ABC, abstractmethod
from typing import NamedTuple

from depscan.models.dependency import License, Scope


class Requirement(NamedTuple):
    """Required package"""

    name: str
    requirement: str  # Version requirement in the notation of the ecosystem
    scope: Scope = Scope.RUNTIME


class PublishedPackage(NamedTuple):
    """Metadata of a published package version"""

    name: str  # In the official spelling
    version: str
    licenses: list[License]
    repository_url: str | None
    archive_url: str | None
    license_url: str | None = None  # If the license itself is not known


class Registry(ABC):
    """Package registry"""

    @staticmethod
    @abstractmethod
    def is_release(version: str) -> bool:
        """
        Check whether a version always refers to the same content

        Args:
            version: Version of a package

        Returns:
            False for branches, requirements and invalid versions, for which neither licenses nor
            vulnerabilities can be determined reliably
        """

    @abstractmethod
    def resolve(self, name: str, requirement: str) -> str | None:
        """
        Find the version a new installation would use

        Args:
            name: Name of the package
            requirement: Version requirement

        Returns:
            Version or None if no published version matches

        Raises:
            ValueError: If the name is invalid
            requests.RequestException: If the registry cannot be read
        """

    @abstractmethod
    def get_package(self, name: str, version: str) -> PublishedPackage | None:
        """
        Get the metadata of a package version

        Args:
            name: Name of the package
            version: Exact version

        Returns:
            Metadata or None if the version is not published

        Raises:
            ValueError: If name, version or metadata are invalid
            requests.RequestException: If the registry cannot be read
        """

    @abstractmethod
    def get_requirements(self, name: str, version: str) -> list[Requirement] | None:
        """
        Get the packages a package version requires

        Args:
            name: Name of the package
            version: Exact version

        Returns:
            Requirements or None if the version is not published

        Raises:
            ValueError: If name, version or metadata are invalid
            requests.RequestException: If the registry cannot be read
        """

# SPDX-FileCopyrightText: 2025 Marc Jose <marc@hahn-jose.de>
# SPDX-License-Identifier: MIT

"""Tests for the dependency model."""

from depscan.models.dependency import Dependency, License, ProjectType, Scope


def test_dependency_is_found_in_set_after_metadata_changed() -> None:
    dependency = Dependency("a", "1.0.0", ProjectType.NPM)
    known = {dependency}
    dependency.licenses = [License("MIT")]
    dependency.repository_url = "https://example.com"
    dependency.dependencies = [Dependency("b", "1.0.0", ProjectType.NPM)]

    assert Dependency("a", "1.0.0", ProjectType.NPM) in known


def test_name_version_and_type_distinguish_dependencies() -> None:
    dependency = Dependency("a", "1.0.0", ProjectType.NPM)

    assert dependency != Dependency("b", "1.0.0", ProjectType.NPM)
    assert dependency != Dependency("a", "2.0.0", ProjectType.NPM)
    assert dependency != Dependency("a", "1.0.0", ProjectType.CARGO)


def test_reference_keeps_metadata_without_nested_dependencies() -> None:
    nested = Dependency("b", "1.0.0", ProjectType.NPM)
    dependency = Dependency("a", "1.0.0", ProjectType.NPM, "url", [License("MIT")], [nested])

    reference = dependency.as_reference(Scope.DEV)

    assert reference == dependency
    assert reference.repository_url == "url"
    assert reference.licenses == [License("MIT")]
    assert reference.dependencies == []
    assert reference.scope == Scope.DEV

# SPDX-FileCopyrightText: 2025 Marc Jose <marc@hahn-jose.de>
# SPDX-License-Identifier: MIT

"""Tests for effective POMs."""

import xml.etree.ElementTree as ET
from pathlib import Path
from typing import Any

import pytest
import requests

from depscan.services.pom_service import PomService
from depscan.utils.logger import Logger

NAMESPACE = 'xmlns="http://maven.apache.org/POM/4.0.0"'


def coordinates(artifact: str, version: str = "1", group: str = "g") -> str:
    return (
        f"<groupId>{group}</groupId><artifactId>{artifact}</artifactId><version>{version}</version>"
    )


def dep(artifact: str, extra: str = "") -> str:
    return (
        f"<dependency><groupId>g</groupId><artifactId>{artifact}</artifactId>{extra}</dependency>"
    )


def managed(*dependencies: str) -> str:
    content = "".join(dependencies)
    return f"<dependencyManagement><dependencies>{content}</dependencies></dependencyManagement>"


@pytest.fixture
def central(monkeypatch: pytest.MonkeyPatch) -> dict[str, str]:
    """Fake Maven Central: maps artifact IDs in version 1 of group g to POM contents."""
    poms: dict[str, str] = {}

    def get(url: str, **_: Any) -> requests.Response:
        response = requests.Response()
        artifact = url.split("/")[-3]
        response.status_code = 200 if artifact in poms else 404
        response._content = f"<project {NAMESPACE}>{poms.get(artifact, '')}</project>".encode()
        return response

    monkeypatch.setattr(requests, "get", get)
    return poms


def load(directory: Path, content: str) -> list[tuple[str, str | None, str | None]]:
    directory.mkdir(parents=True, exist_ok=True)
    path = directory / "pom.xml"
    path.write_text(f"<project {NAMESPACE}>{content}</project>")
    pom = PomService(Logger("CRITICAL")).load(path)
    return [(d.artifact_id, d.version, d.scope) for d in pom.dependencies]


def test_remote_parents_provide_versions_scopes_and_dependencies(
    tmp_path: Path, central: dict[str, str]
) -> None:
    central["parent"] = (
        f"<parent>{coordinates('grandparent')}</parent><artifactId>parent</artifactId>"
        "<properties><x.version>1</x.version><y.version>${base}.5</y.version></properties>"
        + managed(dep("y", "<version>${y.version}</version><scope>test</scope>"))
    )
    central["grandparent"] = (
        coordinates("grandparent")
        + "<properties><base>7</base></properties>"
        + f"<dependencies>{dep('inherited', '<version>3</version>')}</dependencies>"
    )
    content = (
        f"<parent>{coordinates('parent')}</parent><artifactId>child</artifactId>"
        "<properties><x.version>2</x.version></properties>"
        "<dependencies>"
        + dep("x", "<version>${x.version}</version>")
        + dep("y")
        + dep("own", "<version>${project.version}</version>")
        + "</dependencies>"
    )

    assert load(tmp_path, content) == [
        ("x", "2", None),
        ("y", "7.5", "test"),
        ("own", "1", None),
        ("inherited", "3", None),
    ]


def test_managed_dependencies_are_not_dependencies(tmp_path: Path, central: Any) -> None:
    content = managed(dep("m", "<version>1</version>")) + "<dependencies></dependencies>"

    assert load(tmp_path, content) == []


def test_bom_import_has_lower_priority_than_own_management(
    tmp_path: Path, central: dict[str, str]
) -> None:
    central["bom"] = coordinates("bom") + managed(
        dep("a", "<version>10</version>"),
        dep("b", "<version>${project.version}</version>"),
        # Cyclic import
        dep("bom", "<version>1</version><type>pom</type><scope>import</scope>"),
    )
    content = managed(
        dep("bom", "<version>1</version><type>pom</type><scope>import</scope>"),
        dep("a", "<version>20</version>"),
    ) + (f"<dependencies>{dep('a')}{dep('b')}</dependencies>")

    assert load(tmp_path, content) == [("a", "20", None), ("b", "1", None)]


def test_local_parent_is_only_used_if_coordinates_match(
    tmp_path: Path, central: dict[str, str]
) -> None:
    properties = "<properties><v>{}</v></properties>"
    central["other"] = coordinates("other") + properties.format("remote")
    (tmp_path / "pom.xml").write_text(
        f"<project>{coordinates('local')}{properties.format('local')}</project>"
    )
    child = "<parent>{}</parent><dependencies>" + dep("a", "<version>${{v}}</version>")
    child += "</dependencies>"

    assert load(tmp_path / "x", child.format(coordinates("local"))) == [("a", "local", None)]
    assert load(tmp_path / "y", child.format(coordinates("other"))) == [("a", "remote", None)]


def test_licenses_are_inherited(central: dict[str, str]) -> None:
    license_xml = "<licenses><license><name>{}</name></license></licenses>"
    central["parent"] = coordinates("parent") + license_xml.format("MIT")
    central["child"] = f"<parent>{coordinates('parent')}</parent><artifactId>child</artifactId>"
    central["own"] = central["child"] + license_xml.format("Apache-2.0")
    service = PomService(Logger("CRITICAL"))

    for artifact, expected in (("child", "MIT"), ("own", "Apache-2.0")):
        pom = service.fetch("g", artifact, "1")
        assert pom is not None
        assert [lic.name for lic in pom.licenses] == [expected]
    assert service.fetch("g", "missing", "1") is None


BILLION_LAUGHS = (
    '<!DOCTYPE project [<!ENTITY a "aaaaaaaaaa"><!ENTITY b "&a;&a;&a;&a;&a;&a;&a;&a;&a;&a;">]>'
    "<project><name>&b;</name></project>"
)


def test_malicious_poms_are_rejected(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    response = requests.Response()
    response.status_code = 200
    response._content = BILLION_LAUGHS.encode()
    monkeypatch.setattr(requests, "get", lambda *_, **__: response)
    path = tmp_path / "pom.xml"
    path.write_text(BILLION_LAUGHS)
    service = PomService(Logger("CRITICAL"))

    assert service.fetch("g", "evil", "1") is None
    with pytest.raises(ET.ParseError, match="forbidden"):
        service.load(path)


def test_malicious_parent_is_skipped(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    response = requests.Response()
    response.status_code = 200
    response._content = BILLION_LAUGHS.encode()
    monkeypatch.setattr(requests, "get", lambda *_, **__: response)
    content = (
        f"<parent>{coordinates('evil')}</parent>"
        f"<dependencies>{dep('a', '<version>1</version>')}</dependencies>"
    )

    assert load(tmp_path, content) == [("a", "1", None)]


def test_exponential_and_cyclic_properties_stay_unresolved(tmp_path: Path, central: Any) -> None:
    levels = "".join(f"<p{i}>{f'${{p{i + 1}}}' * 50}</p{i}>" for i in range(9))
    content = (
        f"<properties>{levels}<p9>{'x' * 50}</p9><c1>${{c2}}</c1><c2>${{c1}}</c2></properties>"
        "<dependencies>"
        + dep("bomb", "<version>${p0}</version>")
        + dep("cycle", "<version>${c1}</version>")
        + "</dependencies>"
    )

    assert load(tmp_path, content) == [("bomb", "${p0}", None), ("cycle", "${c1}", None)]


def profile(name: str, content: str, active: bool = False) -> str:
    activation = "<activation><activeByDefault>true</activeByDefault></activation>"
    return f"<profile><id>{name}</id>{activation if active else ''}{content}</profile>"


def test_profiles(tmp_path: Path, central: dict[str, str]) -> None:
    central["parent"] = (
        coordinates("parent")
        + "<profiles>"
        + profile("on", f"<dependencies>{dep('p', '<version>1</version>')}</dependencies>", True)
        + profile("off", f"<dependencies>{dep('q', '<version>1</version>')}</dependencies>")
        + "</profiles>"
    )
    path = tmp_path / "pom.xml"
    path.write_text(
        f"<project><parent>{coordinates('parent')}</parent><artifactId>child</artifactId>"
        "<properties><v>1</v><w>1</w></properties>"
        + managed(dep("m", "<version>5</version>"))
        + "<dependencies>"
        + dep("a", "<version>${v}</version>")
        + dep("b", "<version>${w}</version>")
        + "</dependencies><profiles>"
        + profile("on", "<properties><v>2</v></properties>", True)
        + profile(
            "off",
            "<properties><w>3</w></properties><dependencies>"
            + dep("a", "<version>2</version>")
            + dep("b", "<version>${w}</version>")
            + dep("m")
            + "</dependencies>",
        )
        + "</profiles></project>"
    )
    service = PomService(Logger("CRITICAL"))
    default = [("a", "2", False), ("b", "1", False), ("p", "1", False)]

    def summary(all_profiles: bool) -> list[tuple[str, str | None, bool]]:
        pom = service.load(path, all_profiles)
        return [(d.artifact_id, d.version, d.optional) for d in pom.dependencies]

    assert summary(False) == default
    # Inactive profiles of foreign parents are not relevant
    assert summary(True) == [*default, ("b", "3", True), ("m", "5", True)]


def test_repository_urls(central: dict[str, str]) -> None:
    central["parent"] = coordinates("parent") + "<scm><url>https://u:p@e.org/${x}</url></scm>"
    central["child"] = (
        f"<parent>{coordinates('parent')}</parent><artifactId>child</artifactId>"
        "<url>https://e.org/site</url><properties><x>repo</x></properties>"
    )
    central["site"] = coordinates("site") + "<url>https://e.org/site</url><scm/>"
    central["broken"] = coordinates("broken") + "<url>${unknown}</url>"
    service = PomService(Logger("CRITICAL"))

    urls = {name: service.fetch("g", name, "1") for name in ("child", "site", "broken")}

    assert {name: pom and pom.url for name, pom in urls.items()} == {
        "child": "https://e.org/repo",
        "site": "https://e.org/site",
        "broken": None,
    }

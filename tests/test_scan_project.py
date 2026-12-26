# SPDX-FileCopyrightText: 2025 Marc Jose <marc@hahn-jose.de>
# SPDX-License-Identifier: MIT

"""Tests for scanning, transitive resolution, caching and export."""

import csv
import json
from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest

from depscan.models.dependency import Dependency, ProjectType

ECOSYSTEMS = ["package.json", "Cargo.toml", "pom.xml", "build.gradle"]
CHAIN = {"a": ["b"], "b": ["c"], "c": ["d"], "d": ["e"]}

MakeProject = Callable[[str, list[str]], Path]


def tree(dependencies: list[Dependency]) -> dict[str, Any]:
    """Reduce dependencies to nested names, without Maven group IDs."""
    return {dep.name.split(":")[-1]: tree(dep.dependencies) for dep in dependencies}


@pytest.mark.parametrize("manifest", ECOSYSTEMS)
@pytest.mark.parametrize(
    "max_depth, expected, expected_downloads",
    [
        (1, {"a": {}}, []),
        (2, {"a": {"b": {}}}, ["a"]),
        (3, {"a": {"b": {"c": {}}}}, ["a", "b"]),
    ],
)
def test_max_depth_limits_tree_and_downloads(
    make_scanner: Any,
    make_project: MakeProject,
    manifest: str,
    max_depth: int,
    expected: dict[str, Any],
    expected_downloads: list[str],
) -> None:
    downloads: list[str] = []
    scanner = make_scanner(CHAIN, max_depth=max_depth, downloads=downloads)

    assert tree(scanner.scan_project(make_project(manifest, ["a"]))) == expected
    assert downloads == expected_downloads


@pytest.mark.parametrize("manifest", ECOSYSTEMS)
def test_cycle_is_listed_once_and_terminates(
    make_scanner: Any, make_project: MakeProject, manifest: str
) -> None:
    downloads: list[str] = []
    scanner = make_scanner({"a": ["b"], "b": ["a"]}, max_depth=50, downloads=downloads)

    assert tree(scanner.scan_project(make_project(manifest, ["a"]))) == {"a": {"b": {"a": {}}}}
    assert downloads == ["a", "b"]


@pytest.mark.parametrize("manifest", ECOSYSTEMS)
def test_shared_dependency_is_listed_everywhere_but_expanded_once(
    make_scanner: Any, make_project: MakeProject, manifest: str
) -> None:
    downloads: list[str] = []
    graph = {"a": ["x"], "b": ["x"], "x": ["y"]}
    scanner = make_scanner(graph, max_depth=5, downloads=downloads)

    dependencies = scanner.scan_project(make_project(manifest, ["a", "b"]))

    assert tree(dependencies) == {"a": {"x": {"y": {}}}, "b": {"x": {}}}
    assert [lic.name for lic in dependencies[1].dependencies[0].licenses] == ["MIT"]
    assert downloads == ["a", "b", "x", "y"]


def test_dependency_in_two_sections_is_listed_once(make_scanner: Any, tmp_path: Path) -> None:
    project = tmp_path / "project"
    project.mkdir()
    sections = {"dependencies": {"a": "1.0.0"}, "devDependencies": {"a": "1.0.0"}}
    (project / "package.json").write_text(json.dumps(sections))

    assert len(make_scanner({}, max_depth=1).scan_project(project)) == 1


@pytest.mark.parametrize("manifest", ECOSYSTEMS)
def test_cache_keeps_full_depth(
    make_scanner: Any, make_project: MakeProject, tmp_path: Path, manifest: str
) -> None:
    project = make_project(manifest, ["a"])
    db_path = tmp_path / "cache.db"
    expected = {"a": {"b": {"c": {"d": {}}}}}
    downloads: list[str] = []

    first = make_scanner(CHAIN, max_depth=4, db_path=db_path).scan_project(project)
    second = make_scanner(CHAIN, max_depth=4, db_path=db_path, downloads=downloads).scan_project(
        project
    )

    assert tree(first) == expected
    assert tree(second) == expected
    assert downloads == []


def test_json_export_contains_nested_dependencies(
    make_scanner: Any, make_project: MakeProject
) -> None:
    scanner = make_scanner(CHAIN, max_depth=3)
    dependencies = scanner.scan_project(make_project("package.json", ["a"]))

    exported = json.loads(scanner.export_results(dependencies, "json").read_text())

    nested = exported[0]["dependencies"][0]
    assert nested["name"] == "b"
    assert nested["licenses"] == [
        {"name": "MIT", "url": None, "spdx_id": None, "source": "declared"}
    ]
    assert [dep["name"] for dep in nested["dependencies"]] == ["c"]


def test_csv_export_contains_parents(make_scanner: Any, make_project: MakeProject) -> None:
    scanner = make_scanner(CHAIN, max_depth=3)
    dependencies = scanner.scan_project(make_project("package.json", ["a"]))

    with open(scanner.export_results(dependencies, "csv"), encoding="utf-8", newline="") as f:
        rows = [(row["Name"], row["Parent Dependency"]) for row in csv.DictReader(f)]

    assert rows == [("a", ""), ("b", "a@1.0.0"), ("c", "b@1.0.0")]


def test_gradle_dependencies_keep_their_type(make_scanner: Any, make_project: MakeProject) -> None:
    dependencies = make_scanner(CHAIN).scan_project(make_project("build.gradle", ["a"]))

    assert dependencies[0].dependencies[0].project_type == ProjectType.GRADLE


SCOPED_MANIFESTS = {
    "package.json": '{"dependencies": {"r": "1"}, "devDependencies": {"d": "1", "r": "1"}}',
    "Cargo.toml": """
[dependencies]
r = "1"
o = { version = "1", optional = true }
[dev-dependencies]
d = "1"
r = "1"
renamed = { package = "real", version = "1" }
[target.'cfg(unix)'.build-dependencies]
b = "1"
""",
    "pom.xml": "<project><dependencies>"
    + "".join(
        f"<dependency><groupId>g</groupId><artifactId>{name}</artifactId>"
        f"<version>1</version>{extra}</dependency>"
        for name, extra in (
            ("r", ""),
            ("o", "<optional>true</optional>"),
            ("p", "<scope>provided</scope>"),
            ("d", "<scope>test</scope>"),
        )
    )
    + "</dependencies></project>",
    "build.gradle": """
dependencies {
    testImplementation 'g:r:1'
    implementation 'g:r:1'
    compileOnly 'g:p:1'
    annotationProcessor 'g:b:1'
    androidTestImplementation 'g:d:1'
    testCompileOnly 'g:t:1'
}
""",
}


@pytest.mark.parametrize(
    "manifest, expected",
    [
        ("package.json", {"r": "runtime", "d": "dev"}),
        (
            "Cargo.toml",
            {"r": "runtime", "o": "optional", "d": "dev", "real": "dev", "b": "build"},
        ),
        ("pom.xml", {"r": "runtime", "o": "optional", "p": "provided", "d": "dev"}),
        ("build.gradle", {"r": "runtime", "p": "provided", "b": "build", "d": "dev", "t": "dev"}),
    ],
)
@pytest.mark.parametrize("skip_dev", [False, True])
def test_scopes(
    make_scanner: Any, tmp_path: Path, manifest: str, expected: dict[str, str], skip_dev: bool
) -> None:
    project = tmp_path / "project"
    project.mkdir()
    (project / manifest).write_text(SCOPED_MANIFESTS[manifest])
    scanner = make_scanner({}, max_depth=1)
    scanner.config.skip_dev_dependencies = skip_dev

    scopes = {d.name.split(":")[-1]: d.scope.value for d in scanner.scan_project(project)}

    if skip_dev:
        expected = {name: scope for name, scope in expected.items() if scope != "dev"}
    assert scopes == expected


def test_cache_keeps_shared_dependencies_and_cycles(
    make_scanner: Any, make_project: MakeProject, tmp_path: Path
) -> None:
    graph = {"a": ["x"], "b": ["x"], "x": ["y", "a"]}
    project = make_project("package.json", ["a", "b"])
    db_path = tmp_path / "cache.db"
    expected = {"a": {"x": {"y": {}, "a": {}}}, "b": {"x": {}}}

    for _ in range(2):
        scanner = make_scanner(graph, max_depth=5, db_path=db_path)
        assert tree(scanner.scan_project(project)) == expected


def test_cache_does_not_limit_deeper_scans(
    make_scanner: Any, make_project: MakeProject, tmp_path: Path
) -> None:
    project = make_project("package.json", ["a"])
    db_path = tmp_path / "cache.db"
    make_scanner(CHAIN, max_depth=2, db_path=db_path).scan_project(project)

    dependencies = make_scanner(CHAIN, max_depth=4, db_path=db_path).scan_project(project)

    assert tree(dependencies) == {"a": {"b": {"c": {"d": {}}}}}


def test_cache_does_not_keep_failed_downloads(
    make_scanner: Any, make_project: MakeProject, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    project = make_project("package.json", ["a"])
    db_path = tmp_path / "cache.db"
    failing = make_scanner(CHAIN, max_depth=2, db_path=db_path)
    monkeypatch.setattr(failing.clone_service, "clone_npm_package", lambda *_: None)
    assert tree(failing.scan_project(project)) == {"a": {}}

    dependencies = make_scanner(CHAIN, max_depth=2, db_path=db_path).scan_project(project)

    assert tree(dependencies) == {"a": {"b": {}}}


def test_development_dependencies_of_packages_are_not_reported(
    make_scanner: Any, tmp_path: Path
) -> None:
    project = tmp_path / "project"
    project.mkdir()
    (project / "package.json").write_text('{"dependencies": {"a": "1"}}')
    package = tmp_path / "package"
    package.mkdir()
    (package / "package.json").write_text(SCOPED_MANIFESTS["package.json"])
    db_path = tmp_path / "cache.db"

    # They are not installed. The second scan uses the cache
    for _ in range(2):
        scanner = make_scanner({}, max_depth=2, db_path=db_path)
        scanner.clone_service.clone_npm_package = lambda *_: package
        nested = scanner.scan_project(project)[0].dependencies
        assert {dep.name: dep.scope.value for dep in nested} == {"r": "runtime"}


def test_project_file_discovery(make_scanner: Any, tmp_path: Path) -> None:
    # The project itself is below directories that are excluded within a project
    project = tmp_path / "build" / ".hidden" / "project"
    outside = tmp_path / "outside"
    files = ["package.json", "sub/package.json", "sub/build.gradle.kts", "Cargo.toml"]
    excluded = ["node_modules/a/package.json", "build/pom.xml", ".git/pom.xml", "sub/out/pom.xml"]
    for path in [project / name for name in files + excluded] + [outside / "pom.xml"]:
        path.parent.mkdir(parents=True, exist_ok=True)
        path.touch()
    (project / "link").symlink_to(outside)
    (project / "cycle").symlink_to(project)
    scanner = make_scanner({})
    scanner.config.output_dir = project / "results"
    (project / "results").mkdir()
    (project / "results" / "pom.xml").touch()

    def discover() -> list[str]:
        return [str(p.relative_to(project)) for p in scanner._find_project_files(project)]

    expected = ["package.json", "sub/package.json", "Cargo.toml", "sub/build.gradle.kts"]
    assert discover() == expected
    scanner.config.follow_symlinks = True
    assert sorted(discover()) == sorted([*expected, "link/pom.xml"])


def test_queue_limit_drops_expansion_but_not_dependencies(
    make_scanner: Any, make_project: MakeProject
) -> None:
    downloads: list[str] = []
    scanner = make_scanner({"a": ["x"], "b": ["y"]}, max_depth=2, downloads=downloads)
    scanner.config.max_queue_size = 1

    dependencies = scanner.scan_project(make_project("package.json", ["a", "b"]))

    assert tree(dependencies) == {"a": {"x": {}}, "b": {}}


def test_npm_optional_and_peer_dependencies(make_scanner: Any, tmp_path: Path) -> None:
    (tmp_path / "package.json").write_text(
        json.dumps(
            {
                "dependencies": {"r": "1", "o": "1"},
                "optionalDependencies": {"o": "1"},
                "peerDependencies": {"p": "1", "q": "1", "r": "1"},
                "peerDependenciesMeta": {"q": {"optional": True}},
            }
        )
    )

    dependencies = make_scanner({}).scanners[0].scan(tmp_path / "package.json")

    assert {dep.name: dep.scope.value for dep in dependencies} == {
        "r": "runtime",
        "o": "optional",
        "p": "provided",
        "q": "optional",
    }


def test_cargo_workspace_dependencies(make_scanner: Any, tmp_path: Path) -> None:
    (tmp_path / "Cargo.toml").write_text(
        '[workspace.dependencies]\na = "1.2"\nb = { package = "real-b", version = "2" }\n'
    )
    member = tmp_path / "crates" / "member" / "Cargo.toml"
    member.parent.mkdir(parents=True)
    member.write_text(
        "[dependencies]\na.workspace = true\n"
        "b = { workspace = true, optional = true }\nmissing.workspace = true\n"
    )

    dependencies = make_scanner({}).scanners[1].scan(member)

    assert [(dep.name, dep.version, dep.scope.value) for dep in dependencies] == [
        ("a", "1.2", "runtime"),
        ("real-b", "2", "optional"),
        ("missing", "unknown", "runtime"),
    ]


def test_maven_managed_versions_apply_to_transitive_dependencies(
    make_scanner: Any, tmp_path: Path
) -> None:
    def pom(version: str) -> str:
        return (
            "<project><dependencyManagement><dependencies><dependency><groupId>g</groupId>"
            f"<artifactId>b</artifactId><version>{version}</version></dependency></dependencies>"
            "</dependencyManagement><dependencies><dependency><groupId>g</groupId>"
            "<artifactId>a</artifactId><version>1.0.0</version></dependency></dependencies>"
            "</project>"
        )

    versions = []
    for index, version in enumerate(["9", "8"]):
        project = tmp_path / f"project{index}"
        project.mkdir()
        (project / "pom.xml").write_text(pom(version))
        # The cache is shared, but must not contain the versions managed by a project
        scanner = make_scanner(CHAIN, max_depth=3, db_path=tmp_path / "cache.db")
        nested = scanner.scan_project(project)[0].dependencies[0]
        versions.append((nested.name, nested.version, tree(nested.dependencies)))

    assert versions == [("g:b", "9", {"c": {}}), ("g:b", "8", {"c": {}})]


@pytest.mark.parametrize(
    "manifest, content",
    [
        ("pom.xml", "<project>"),
        ("pom.xml", "<!DOCTYPE x []><project/>"),
        ("package.json", '{"dependencies": []}'),
        ("package.json", '{"a":' * 100000),
        ("Cargo.toml", "= broken"),
    ],
)
def test_broken_file_does_not_stop_the_scan(
    make_scanner: Any, tmp_path: Path, manifest: str, content: str
) -> None:
    broken = tmp_path / "project" / "broken" / manifest
    intact = tmp_path / "project" / "intact" / "build.gradle"
    for path, text in ((broken, content), (intact, "implementation 'g:a:1'")):
        path.parent.mkdir(parents=True)
        path.write_text(text)
    scanner = make_scanner({}, max_depth=1)

    assert [dep.name for dep in scanner.scan_project(tmp_path / "project")] == ["g:a"]
    assert set(scanner.failed_files) == {broken}


def test_credentials_are_removed_from_versions(make_scanner: Any, tmp_path: Path) -> None:
    project = tmp_path / "project"
    project.mkdir()
    url = "git+https://user:s3cret@example.com/a.git?token=s3cret#main"
    (project / "package.json").write_text(json.dumps({"dependencies": {"a": url, "b": url}}))
    (project / "package-lock.json").write_text(
        json.dumps({"packages": {"node_modules/b": {"version": "1.0.0", "resolved": url}}})
    )
    (project / "Cargo.toml").write_text(
        '[dependencies]\nc = { git = "https://s3cret@example.com/c" }\n'
    )
    scanner = make_scanner({}, max_depth=1)

    dependencies = scanner.scan_project(project)

    assert [dep.version for dep in dependencies] == [
        "git+https://example.com/a.git#main",
        "git+https://example.com/a.git#main",
        "git:https://example.com/c",
    ]
    assert "s3cret" not in scanner.export_results(dependencies).read_text()


@pytest.mark.parametrize(
    "manifest, content, name",
    [
        ("package.json", '{"dependencies": {"a": {}, "b": "1"}}', "a"),
        ("Cargo.toml", '[dependencies]\na = 1\nb = "1"\n', "a"),
        (
            "pom.xml",
            "<project><dependencies><dependency><artifactId>a</artifactId></dependency>"
            "<dependency><groupId>g</groupId><artifactId>b</artifactId><version>1</version>"
            "</dependency></dependencies></project>",
            "unknown:a",
        ),
    ],
)
def test_unreadable_dependencies_are_reported(
    make_scanner: Any, tmp_path: Path, manifest: str, content: str, name: str
) -> None:
    project = tmp_path / "project"
    project.mkdir()
    (project / manifest).write_text(content)

    dependencies = make_scanner({}, max_depth=1).scan_project(project)

    assert len(dependencies) == 2
    assert (dependencies[0].name, dependencies[0].version) == (name, "unknown")


def test_missing_dependencies_are_recorded(
    make_scanner: Any, make_project: MakeProject, monkeypatch: pytest.MonkeyPatch
) -> None:
    scanner = make_scanner({"a": ["c"], "c": ["d"]}, max_depth=2)
    download = scanner.clone_service.clone_npm_package
    monkeypatch.setattr(
        scanner.clone_service,
        "clone_npm_package",
        lambda name, version: None if name == "b" else download(name, version),
    )

    scanner.scan_project(make_project("package.json", ["a", "b"]))

    assert [dep.name for dep in scanner.incomplete] == ["b"]
    assert [dep.name for dep in scanner.cut_off] == ["c"]


@pytest.mark.parametrize("follow", [False, True])
@pytest.mark.parametrize("name", ["requirements.txt", "package.json", "package-lock.json"])
def test_symlinks_out_of_the_project_are_not_read(
    make_scanner: Any, tmp_path: Path, name: str, follow: bool
) -> None:
    project = tmp_path / "project"
    project.mkdir()
    (project / "package.json").write_text('{"dependencies": {"a": "1.0.0"}}')
    contents = {
        "requirements.txt": "secret==1.0.0",
        "package.json": '{"dependencies": {"secret": "1.0.0"}}',
        "package-lock.json": '{"packages": {"node_modules/a": {"version": "9.9.9"}}}',
    }
    (tmp_path / "outside").write_text(contents[name])
    (project / name).unlink(missing_ok=True)
    (project / name).symlink_to(tmp_path / "outside")
    scanner = make_scanner({}, max_depth=1)
    scanner.config.follow_symlinks = follow

    found = {dep.name + dep.version for dep in scanner.scan_project(project)}

    assert bool(found & {"secret1.0.0", "a9.9.9"}) == follow
    assert bool(scanner.failed_files) != follow


@pytest.mark.parametrize("follow", [False, True])
def test_references_out_of_the_project(make_scanner: Any, tmp_path: Path, follow: bool) -> None:
    project = tmp_path / "x" / "project"
    outside = tmp_path / "outside"
    for directory in (project / "maven", project / "cargo", outside):
        directory.mkdir(parents=True)
    ids = "<groupId>g</groupId><artifactId>p</artifactId><version>1</version>"
    (outside / "pom.xml").write_text(
        f"<project>{ids}<properties><v>s3cret</v></properties></project>"
    )
    (outside / "Cargo.toml").write_text('[workspace.dependencies]\na = "9.9.9"\n')
    (outside / "uv.lock").write_text('[[package]]\nname = "a"\nversion = "9.9.9"\n')
    (project / "maven" / "pom.xml").write_text(
        f"<project><parent>{ids}<relativePath>../../../outside/pom.xml</relativePath></parent>"
        "<dependencies><dependency><groupId>g</groupId><artifactId>a</artifactId>"
        "<version>${v}</version></dependency></dependencies></project>"
    )
    (project / "cargo" / "Cargo.toml").write_text(
        '[package]\nname = "x"\nworkspace = "../../../outside"\n'
        "[dependencies]\na.workspace = true\n"
    )
    scanner = make_scanner({}, max_depth=1)
    scanner.config.follow_symlinks = follow

    versions = {dep.version for dep in scanner.scan_project(project)}

    assert bool(versions & {"s3cret"}) == follow
    assert bool(versions & {"9.9.9"}) == follow


def test_lock_file_next_to_a_symlinked_project_file(make_scanner: Any, tmp_path: Path) -> None:
    project = tmp_path / "project"
    (project / "real").mkdir(parents=True)
    (project / "linked").mkdir()
    (project / "real" / "shared.toml").write_text("[project]\ndependencies = ['a==1.0.0']")
    (project / "linked" / "pyproject.toml").symlink_to(project / "real" / "shared.toml")
    (tmp_path / "secret").write_text('[[package]]\nname = "a"\nversion = "9.9.9"\n')
    (project / "linked" / "uv.lock").symlink_to(tmp_path / "secret")
    scanner = make_scanner({}, max_depth=1)

    assert "9.9.9" not in {dep.version for dep in scanner.scan_project(project)}
    assert scanner.failed_files == [project / "linked" / "pyproject.toml"]


def test_downloaded_files_do_not_refer_to_local_ones(make_scanner: Any, tmp_path: Path) -> None:
    ids = "<groupId>g</groupId><artifactId>p</artifactId><version>1</version>"
    (tmp_path / "pom.xml").write_text(
        f"<project>{ids}<properties><v>s3cret</v></properties></project>"
    )
    (tmp_path / "package").mkdir()
    path = tmp_path / "package" / "pom.xml"
    path.write_text(
        f"<project><parent>{ids}</parent><dependencies><dependency><groupId>g</groupId>"
        "<artifactId>a</artifactId><version>${v}</version></dependency></dependencies></project>"
    )
    pom_service = make_scanner({}).pom_service
    pom_service._raw["g:p:1"] = None  # Not available in Maven Central

    assert pom_service.load(path).dependencies[0].version == "s3cret"
    assert pom_service.load(path, published=True).dependencies[0].version == "${v}"


def test_symlinks_within_the_project_are_read(make_scanner: Any, tmp_path: Path) -> None:
    project = tmp_path / "project"
    (project / "sub").mkdir(parents=True)
    (project / "shared.json").write_text('{"dependencies": {"a": "1.0.0"}}')
    (project / "sub" / "package.json").symlink_to(project / "shared.json")
    scanner = make_scanner({}, max_depth=1)

    assert [dep.name for dep in scanner.scan_project(project)] == ["a"]
    assert scanner.failed_files == []


def test_default_depth_without_lock_file(make_scanner: Any, make_project: Any) -> None:
    graph = {"a": ["b"], "b": ["c"], "c": ["d"], "d": ["e"], "e": []}
    scanner = make_scanner(graph, max_depth=None)

    (found,) = scanner.scan_project(make_project("package.json", ["a"]))

    assert found.dependencies[0].dependencies[0].name == "c"
    assert found.dependencies[0].dependencies[0].dependencies == []
    assert {item.name for item in scanner.cut_off} == {"c"}

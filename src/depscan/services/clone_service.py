# SPDX-FileCopyrightText: 2025 Marc Jose <marc@hahn-jose.de>
# SPDX-License-Identifier: MIT

"""
Service for cloning and downloading dependency repositories.

This module handles downloading dependencies from their respective package registries,
extracting them, and preparing them for analysis. It supports multiple package ecosystems
including NPM, Cargo (Rust), and Maven.
"""

import hashlib
import json
import shutil
import tempfile
from pathlib import Path

from depscan.models.dependency import ProjectType
from depscan.services.crates_index import OTHER_SOURCES, CratesIndex
from depscan.services.git_service import GitService
from depscan.services.npm_index import NpmIndex
from depscan.services.pom_service import PomService, are_valid_coordinates
from depscan.utils.http_client import HttpClient
from depscan.utils.logger import Logger


class CloneService:
    """Service for cloning dependency repositories"""

    def __init__(
        self,
        clone_dir: Path | None = None,
        logger: Logger | None = None,
        crates_index: CratesIndex | None = None,
        http: HttpClient | None = None,
        npm_index: NpmIndex | None = None,
        pom_service: PomService | None = None,
        git_service: GitService | None = None,
    ):
        """
        Initialize the clone service

        Args:
            clone_dir: Directory where dependencies are cloned
                       If None, a temporary directory are used
            logger: Logger instance
            crates_index: Index used to resolve crate versions
            http: HTTP client
            npm_index: Index used to resolve npm versions
            pom_service: Service used to download Maven artifacts
            git_service: Service used to read packages from repositories
        """
        self.logger = logger or Logger()
        self.http = http or HttpClient(logger=self.logger)
        self.crates_index = crates_index or CratesIndex(self.http)
        self.npm_index = npm_index or NpmIndex(self.http, self.logger)
        self.pom_service = pom_service or PomService(self.logger, self.http)
        self.git_service = git_service or GitService(self.http, self.logger)

        if clone_dir is None:
            self.base_dir = Path(tempfile.mkdtemp(prefix="depscan_"))
        else:
            self.base_dir = clone_dir
            self.base_dir.mkdir(parents=True, exist_ok=True)

    def clone_npm_package(self, package_name: str, version: str) -> Path | None:
        """
        Download the manifest of an NPM package from the registry

        Args:
            package_name: Name of the NPM package
            version: Version of the package

        Returns:
            Path to the directory containing package.json or None if the download failed
        """
        try:
            package = self.git_service.get_package(package_name, version, ProjectType.NPM)
            if package is not None:
                directory = hashlib.sha256(f"{package_name}@{version}".encode()).hexdigest()
                package_dir = self.base_dir / "git" / directory
                package_dir.mkdir(parents=True, exist_ok=True)
                manifest_path = package_dir / "package.json"
                manifest_path.write_text(json.dumps(package.manifest), encoding="utf-8")
                return package_dir

            # npm would run foreign build scripts for other repositories and URLs, and read local
            # files for directories, so these are not supported
            target, resolved = self.npm_index.resolve(package_name, version)
            if resolved is None:
                raise ValueError("no published version matches")

            package_dir = self.base_dir / "npm" / target / resolved
            manifest_path = package_dir / "package.json"
            if manifest_path.exists():
                return package_dir

            # npm also takes the dependencies from the registry instead of the package itself
            manifest = self.npm_index.get_manifest(target, resolved)
            if manifest is None:
                raise ValueError("not published")
            package_dir.mkdir(parents=True, exist_ok=True)
            manifest_path.write_text(json.dumps(manifest), encoding="utf-8")
            return package_dir

        except Exception as e:
            self.logger.error(f"Error cloning NPM package {package_name}@{version}: {e}")
            return None

    def clone_cargo_crate(self, crate_name: str, version: str) -> Path | None:
        """
        Download the manifest of a Cargo crate from its registry

        Only Cargo.toml is extracted from the crate archive; no code is built or run.

        Args:
            crate_name: Name of the Cargo crate
            version: Version requirement from Cargo.toml

        Returns:
            Path to the directory containing Cargo.toml or None if the download failed
        """
        if version.startswith(OTHER_SOURCES):
            self.logger.debug(f"Not from a registry, skipping download: {crate_name}@{version}")
            return None

        try:
            resolved = self.crates_index.resolve(crate_name, version)
            if resolved is None:
                raise ValueError("no published version matches")

            crate_id = f"{crate_name}-{resolved}"
            crate_dir = self.base_dir / "cargo" / crate_id
            manifest_path = crate_dir / "Cargo.toml"
            if manifest_path.exists():
                return crate_dir

            content = self.crates_index.read_manifest(crate_name, resolved)
            crate_dir.mkdir(parents=True, exist_ok=True)
            manifest_path.write_bytes(content)
            return crate_dir

        except Exception as e:
            self.logger.error(f"Error cloning Cargo crate {crate_name}@{version}: {e}")
            return None

    def clone_maven_artifact(self, group_id: str, artifact_id: str, version: str) -> Path | None:
        """
        Download the POM of a Maven artifact

        Args:
            group_id: Group ID of the Maven artifact
            artifact_id: Artifact ID of the Maven artifact
            version: Version of the artifact

        Returns:
            Path to the cloned repository or None if cloning failed
        """
        try:
            if not are_valid_coordinates(group_id, artifact_id, version):
                raise ValueError("invalid or unresolved coordinates")

            # Create directory for this artifact
            artifact_dir = self.base_dir / "maven" / f"{group_id}.{artifact_id}-{version}"
            artifact_dir.mkdir(parents=True, exist_ok=True)

            response = self.pom_service.download(group_id, artifact_id, version, "pom")
            if response is None:
                raise ValueError("not published")
            (artifact_dir / "pom.xml").write_bytes(response.content)

            return artifact_dir

        except Exception as e:
            self.logger.error(
                f"Error cloning Maven artifact {group_id}:{artifact_id}@{version}: {e}"
            )
            return None

    def clone_gradle_artifact(self, group_id: str, artifact_id: str, version: str) -> Path | None:
        """
        Clone a Gradle artifact (uses Maven repository)

        Args:
            group_id: Group ID of the Gradle artifact
            artifact_id: Artifact ID of the Gradle artifact
            version: Version of the artifact

        Returns:
            Path to the cloned repository or None if cloning failed
        """
        # Gradle artifacts are generally hosted in Maven repositories
        # This reuses the Maven cloning logic
        return self.clone_maven_artifact(group_id, artifact_id, version)

    def cleanup(self) -> None:
        """Clean up temporary directories"""
        if self.base_dir and self.base_dir.exists():
            shutil.rmtree(self.base_dir)

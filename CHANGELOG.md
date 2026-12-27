# Changelog

All notable changes to python-depscan. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the versions follow [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added

- `--license-decisions` names files with decisions about the licenses of single packages: accepted, denied
  or an action is required

### Changed

- Cargo: optional dependencies of third-party crates that are copied into the project are only reported
  if the project enables a feature that needs them
- Without `--max-depth`, lock files are followed to the end, so that no package is missing. The limit of 3
  only applies to dependencies that no lock file contains
- Cargo: the features of crates are requested at the same time and kept in the database (`--db-path`)
- The summary of `--check-vulnerabilities` contains the number of checked packages

### Fixed

- Cargo: in projects with several lock files, crates that only another one contains are no longer followed
  with estimated versions, which reported crates that are not used

## [0.1.1] - 2026-12-26

### Changed

- Cargo: crates in `Cargo.lock` that no enabled feature needs are no longer reported, because Cargo never
  builds them

### Fixed

- Cargo: crates that a project requires from a Git repository are read at the commit in `Cargo.lock`
  instead of the newest one, whose optional dependencies were reported as well
- Cargo: the dependencies of a crate that occurs in several lock files are complete

## [0.1.0] - 2026-12-26

The first public version.

### Added

- Finds the dependencies of npm, Cargo, Maven, Gradle, Python, .NET and PHP projects, with the exact
  versions of lock files
- Looks up the licenses in the package registries, in Git repositories and in license files, and says
  how reliable each one is
- Checks licenses against lists of allowed and denied ones, and collects license texts
- Finds known vulnerabilities with the OSV database, on request
- Exports the result as JSON, CSV, HTML page or SBOM (CycloneDX and SPDX)
- Reads private registries and Git servers, with access data from environment variables
- Keeps packages in a database that several projects can share

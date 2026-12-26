# Changelog

All notable changes to python-depscan. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the versions follow [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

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

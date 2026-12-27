# python-depscan

[![CI](https://github.com/MarcJose/python-depscan/actions/workflows/ci.yml/badge.svg?branch=main&event=push)](https://github.com/MarcJose/python-depscan/actions/workflows/ci.yml?query=branch%3Amain)
[![Security](https://github.com/MarcJose/python-depscan/actions/workflows/security.yml/badge.svg?branch=main)](https://github.com/MarcJose/python-depscan/actions/workflows/security.yml?query=branch%3Amain)
[![OpenSSF Scorecard](https://api.scorecard.dev/projects/github.com/MarcJose/python-depscan/badge)](https://scorecard.dev/viewer/?uri=github.com/MarcJose/python-depscan)
[![License: MIT](https://img.shields.io/github/license/MarcJose/python-depscan)](LICENSE)

Command line tool that lists the dependencies of a project, including nested ones, with their licenses.
It only reads files and never builds or runs the code of a project or package.

## Features

- Scans several types of projects:
  - JavaScript (`package.json`)
  - Rust (`Cargo.toml`)
  - Maven (`pom.xml`)
  - Gradle (`build.gradle`, `build.gradle.kts`)
  - Python (`pyproject.toml`, `requirements*.txt`, `Pipfile`, `setup.cfg`, `setup.py`)
  - .NET (`*.csproj`, `*.fsproj`, `*.vbproj`, `packages.config`)
  - PHP (`composer.json`)
- Looks up the license of each package and says how reliable it is
- Exports the result as JSON, CSV, HTML page or SBOM (CycloneDX, SPDX)
- Checks licenses against lists of allowed and denied ones
- Collects license texts and copyright notices
- Finds known vulnerabilities
- Keeps packages in a SQLite database, which makes further scans faster

## Installation

You need Python 3.11 or newer:

```shell
pip install git+https://github.com/MarcJose/python-depscan.git
```

## Usage

### Command line

```bash
# Basic usage
depscan /path/to/project

# With options
depscan /path/to/project --output-dir ./results --format csv --skip-dev --max-depth 2

# With database caching
depscan /path/to/project --db-path ./dependencies.db

# Optimize the database after scanning
depscan /path/to/project --db-path ./dependencies.db --optimize-db
```

### Options

- `project_path`: Path to the project directory to scan
- `--output-dir`: Directory where scan results are saved (default: ./dependency_scan_results)
- `--skip-dev`: Skip development dependencies
- `--max-depth`: Maximum depth for dependency scanning. By default, lock files are followed to the end, and
  other dependencies up to depth 3, since their versions are estimates
- `--format`: Output format, see below (default: json)
- `--db-path`: Path to SQLite database file for caching dependency information
- `--cache-days`: Maximum age of cached data in days (default: 30); 0 updates everything
- `--optimize-db`: Remove data older than `--cache-days` after scanning and reduce the size of the database
- `--log-level`: Set the logging level (DEBUG, INFO, WARNING, ERROR, CRITICAL, default: INFO)
- `--cache-only`: Send no requests and use only the data in the database. Everything that is missing there
  is reported as unknown, so scan with the same options and network access first. Version ranges and
  platforms (BOMs) without a lock file and the dependencies of .NET packages without one cannot be determined
- `--quiet`: Write the progress and warnings only to `scan.log`, not to the terminal
- `--timeout`: Timeout per network request in seconds (default: 30)
- `--rate-limit`: Maximum requests per second and host (crates.io is always limited to 1)
- `--max-queue-size`: Maximum number of dependencies waiting to be expanded (default: 10000)
- `--follow-symlinks`: Search symlinked directories for project files
- `--ignore-lock-files`: Use the versions from project files instead of those from lock files
- `--no-license-detection`: Do not search packages without published license for license files
- `--allowed-licenses`: Comma-separated SPDX identifiers; all other licenses are denied
- `--denied-licenses`: Comma-separated SPDX identifiers; takes precedence over allowed licenses
- `--license-decisions LIST`: Files with decisions about the licenses of single packages, see below
- `--fail-on-license-issue`: Exit with code 3 if a license is denied, needs a review or requires an action,
  or if packages are missing because of `--max-depth`
- `--license-texts`: Collect the license files of all packages in `THIRD_PARTY_LICENSES.txt`
- `--output-file PATH`: File for the scan results, by default a file in the output directory
- `--include-scopes LIST`: Report only these scopes, for example `runtime,optional`
- `--fail-on-circular`: Exit with code 5 if there are circular dependencies
- `--exclude LIST`: Do not search these files and directories, for example `examples,tests/data,*.csproj`
- `--config PATH`: Configuration file, see below
- `--check-vulnerabilities`: Search the OSV database for known vulnerabilities
- `--fail-on-vulnerability [SEVERITY]`: Exit with code 4 if there is a vulnerability of this severity
  (`low`, `medium`, `high` or `critical`, default: `low`) or higher, or if packages could not be checked
- `--allow-unchecked`: Do not fail because of packages that could not be checked for vulnerabilities

The exit code is 0 on success, 1 if the scan failed or a project file could not be read, 2 for invalid
arguments, 3 for license issues, 4 for vulnerabilities (see below), 5 for circular
dependencies and 130 if the scan was interrupted.
Results found so far are saved in that case. Vulnerabilities take precedence over license issues.

Options without value can be disabled with `--no-`, for example `--no-skip-dev`, if they are enabled in the
configuration file.

### Configuration file

Options can also be set in `.depscan.yml`, or in the section `[tool.depscan]` of `pyproject.toml`. The
names are those of the options, and options on the command line take precedence:

```yaml
max_depth: 10
skip_dev: true
exclude: [examples, tests/data]
allowed_licenses: [MIT, ISC, Apache-2.0, BSD-*]
fail_on_license_issue: true
```

The file is read from the current directory. If you scan a project in another directory, its
configuration is not used, because it could permit its own licenses. `output_dir`, `output_file`,
`db_path`, `optimize_db`, `follow_symlinks`, `check_vulnerabilities`, `fail_on_vulnerability`,
`allow_unchecked`, `license_decisions` and `registries` are only permitted in a file that you name with `--config`. The file is
not used either if an option `--fail-on-...` is given on the command line. In a CI job for contributions
of others, use `--config` with a file they cannot change.

### Private registries

A file named with `--config` can also contain private registries:

```yaml
registries:
  npm:
    - url: https://npm.example.com
      scopes: ["@example"]
      token_env: NPM_TOKEN
  maven:
    - url: https://maven.example.com/releases
      groups: [com.example]
      username_env: MAVEN_USER
      password_env: MAVEN_PASSWORD
  nuget:
    - url: https://pkgs.dev.azure.com/example/_packaging/feed/nuget/v3/index.json
      packages: ["Example.*"]
      username_env: AZURE_USER
      password_env: AZURE_TOKEN
  composer:
    - url: https://repo.packagist.com/example
      packages: ["example/*"]
      username_env: PACKAGIST_USER
      password_env: PACKAGIST_TOKEN
  python:
    - url: https://gitlab.example.com/api/v4/groups/1/-/packages/pypi/simple
      packages: ["example-*"]
      username_env: GITLAB_USER
      password_env: GITLAB_TOKEN
  cargo:
    - url: https://cargo.example.com/index
      packages: ["example-*"]
      token_env: CARGO_TOKEN
  gitlab:
    - url: https://gitlab.example.com
      token_env: GITLAB_TOKEN
  github:
    - url: https://github.com
      token_env: GITHUB_TOKEN
    - url: https://github.example.com
      token_env: GHE_TOKEN
  azure:
    - url: https://dev.azure.com/example
      token_env: AZURE_TOKEN
  archives:
    - url: https://files.example.com/npm
```

Artifactory of JFrog uses these addresses, where `libs` is the name of the repository:

| Ecosystem | Address |
| --- | --- |
| npm | `https://example.jfrog.io/artifactory/api/npm/libs` |
| Maven, Gradle | `https://example.jfrog.io/artifactory/libs` |
| NuGet | `https://example.jfrog.io/artifactory/api/nuget/v3/libs/index.json` |
| Composer | `https://example.jfrog.io/artifactory/api/composer/libs` |
| Python | `https://example.jfrog.io/artifactory/api/pypi/libs/simple` |
| Cargo | `https://example.jfrog.io/artifactory/api/cargo/libs/index` |

- Tokens and passwords are read from the environment variables with these names. They are only sent to
  the registry they belong to, and only with HTTPS.
- `token_env` is sent as bearer token. If a registry expects a user name with the token, use
  `username_env` and `password_env`.
- Packages with one of the `scopes`, `groups` (including their subgroups) or `packages` (`*` is only
  permitted at the end) are only searched in this registry, so that their names are not sent to other
  registries and nobody else can publish a package with the same name.
- An npm registry without `scopes` replaces npmjs.org. The other registries are
  searched before the public one if they have no names. Use this for mirrors.
- `nuget` needs the address of the service index (version 3), `composer` the directory of `packages.json`
  and `python` the simple index, which is also used by pip.
- `cargo` needs the address of the sparse index. Like Cargo, the token is sent without a type, so the variable
  must contain `Bearer <token>` if the registry expects this, for example Artifactory. Registries with an index in a
  Git repository are not supported. If `.cargo/config.toml` replaces crates.io with a mirror, add the mirror
  without `packages`. Otherwise the licenses are marked as `inferred`, also with `Cargo.lock`. Files in
  directories above the project are considered, except the one in your home directory.
- `gitlab` is used for dependencies from Git repositories on this server. Add `https://gitlab.com` for
  private repositories there.
- `github` is used for private repositories, and to download PHP packages for `--license-texts`, because
  GitHub limits requests without token. Entries with other addresses are servers of GitHub Enterprise, also
  those below `ghe.com`.
- `azure` is used for Git repositories in this organization of Azure DevOps. The token needs the permission to
  read code. For packages in Azure Artifacts, configure the feed as registry.
- `archives` permits to download npm packages that a project requires by a URL below this address.

Licenses are marked as `inferred` if a package can come from a registry that is not listed here. This is
determined from lock files, `.npmrc`, `.yarnrc.yml`, `pom.xml`, Gradle files, `nuget.config`,
`composer.json`, `Cargo.toml`, `.cargo/config.toml` and Python project files. Settings of the user, such
as `~/.npmrc` and `~/.m2/settings.xml`, are not read. If you use a mirror, add it here to avoid this.

### Dependencies from Git repositories

npm, Cargo and Python packages from repositories on GitHub, GitLab.com and the configured servers of GitHub
Enterprise, GitLab and Azure DevOps are read at the revision in the lock file or project file. The files are
only read in memory; `git` is not needed, and nothing is built or run. The license comes from the project file of the package, otherwise from its license files.

- Without a lock file, a branch or tag is read as it is now. Its data is not cached.
- For private repositories and own servers, configure them as described above. Access data in URLs is not
  used.
- Crates are also searched in submodules, whose own license applies. This is not possible with Azure DevOps.
- For npm, `#semver:` ranges are resolved with the tags of the repository.
- Dependencies are taken from the lock file, otherwise from the package itself. For Python this needs
  `pyproject.toml`, `setup.cfg` or literal values in `setup.py`. If the dependencies are determined by code or
  other files, they are reported as missing.
- npm packages can also be archives (`.tgz`). They are downloaded from npm registries, releases on GitHub and
  the `archives` in the configuration. Others are not requested, since a foreign project could otherwise
  send requests to any address, for example in your network.
- Packages from other servers and archives are listed, but their license has to be checked manually. Their
  names are not looked up in a public registry, where a different package can have the same name.

### Packages in the project

Modules of the project itself are not listed as dependencies, see below. For other npm packages and crates from
directories (`file:`, `path`) and npm archives in the project, the license is read from there. Nothing outside of the scanned
directory is read. Crates and npm packages from directories are also listed if they are scanned themselves, but have another
license than the project that requires them, for example copies of third-party packages. If the same path means different packages in several project files, the license stays unknown.

### Lock files

If a lock file exists, the report contains the exact installed versions. Supported are
`package-lock.json`, `npm-shrinkwrap.json`, `yarn.lock`, `pnpm-lock.yaml`, `bun.lock`, `Cargo.lock`, `gradle.lockfile`, `uv.lock`,
`poetry.lock`, `pdm.lock`, `pylock.toml`, `Pipfile.lock`, `packages.lock.json` and
`composer.lock`. Those of npm, Yarn, pnpm, Bun, Cargo and uv can also be in the root
of a workspace. Exact versions in Python requirements files apply to all dependencies.

`Cargo.lock` also contains crates that no enabled feature needs. They are never built, so they are not
reported. All features of the project itself and all target platforms count as enabled. Of a third-party
crate that is copied into the project, only the requested features count. Such a copy has another license
than the project, and is not a member of its workspace. If the features
of a crate are not known, for example because it is from a private registry, everything it requires is reported.

The binary format `bun.lockb` is not supported; `bun install --save-text-lockfile` converts it.

Without a lock file, the report contains the versions that a new installation would use today. They can
differ from those you have installed or delivered.

For snapshots of Maven, the newest build is read. Their licenses are marked as `other_version`, since the build
in use can be another one.

For Maven, dependencies of profiles that are not active by default are reported as `optional`, because it
depends on the build whether they are used. For Gradle, variables with a fixed text, `gradle.properties`,
version catalogs, local scripts added with `apply from` and platforms (BOMs, including that of Spring
Boot) are supported. Other versions are reported as written or as `unknown`. Plugins are not reported.

Modules of the project itself are not reported as dependencies, and their names are not sent to a
registry. This applies to workspaces of npm, Yarn and pnpm, modules of a Maven or Gradle build, project
references of .NET, and to crates and Python packages from directories of the project. If a module is
excluded with `--exclude`, or if it is not certain that the local package is used, it is reported like any
other package.

Development dependencies are reported for the project itself, but not for its dependencies, because
package managers do not install them there.

### License check

```bash
depscan /path/to/project --allowed-licenses "MIT,ISC,Apache-2.0,BSD-*" --fail-on-license-issue
```

The result for each package is written to `license_check.csv`:

- `allowed`: the policy permits the license published for this version
- `denied`: the license is denied, or not in the list of allowed licenses
- `review`: the license is missing, not known or not certain, it is unclear whether several
  licenses all apply, or the dependencies of the package could not be determined
- `action`: somebody has decided that an action is required, see below

`MIT OR GPL-3.0` is allowed if one of the licenses is, `MIT AND GPL-3.0` only if both are.
`GPL-3.0` in a list also covers `GPL-3.0-only` and `GPL-3.0-or-later`. Copyleft and proprietary
licenses are always listed on the console, as is the number of packages whose dependencies are
missing because of `--max-depth`. `--fail-on-license-issue` fails in this case, so increase
`--max-depth` if necessary. Packages needed only for development are not checked.

#### Decisions about single packages

If somebody has reviewed a package, record the result in a file and name it with `--license-decisions`:

```yaml
decisions:
  - package: trove-classifiers
    type: python
    license: Apache Software License
    decision: accepted
    reason: The license file contains Apache-2.0
    by: Jane Doe
    date: 2026-12-27
  - package: libcosmic
    type: cargo
    license: MPL-2.0
    decision: action
    reason: Publish our changes to its files
```

- `package`, `type` and `license` are those in `license_check.csv`. If the license changes, the decision no
  longer applies and the package is reported again. If no license was found, use `""` and add a `version`.
- `decision` is `accepted`, `action` or `denied`. It takes precedence over the lists of licenses.
  `--fail-on-license-issue` fails because of `action`, so change it to `accepted` when the action is done.
- `reason` is required and becomes part of the report, like `by` and `date`.
- `version` limits the decision to matching versions, for example `2.*`. After the day `valid_until`, the
  decision no longer applies.

Several projects can use the same file. Separate several files with commas, for example one for all projects
and one for a single project. If decisions contradict each other, the strictest one applies: `denied`, then
`action`, then `accepted`. Do not keep the files in a project whose contributors must not decide about
licenses.

`--license-texts` collects license, copyright and notice files from the published packages, again
without those needed only for development. Packages without such files are listed, so that you can
add the texts manually.

### Output formats

| `--format` | File | Content |
| --- | --- | --- |
| `json` | `dependencies.json` | Dependency tree (default) |
| `csv` | `dependencies.csv` | One row for each use of a package |
| `html` | `dependencies.html` | Page with packages, vulnerabilities and dependency tree |
| `cyclonedx` | `dependencies.cdx.json` | SBOM in the format CycloneDX 1.6 |
| `cyclonedx-xml` | `dependencies.cdx.xml` | The same as XML |
| `spdx` | `dependencies.spdx.json` | SBOM in the format SPDX 2.3 |
| `spdx-tv` | `dependencies.spdx` | The same in the tag-value format |

SBOMs state where they are incomplete, and mark only licenses as declared that are published for the
version in question. If a registry lists several licenses without stating how they relate, SPDX
contains `NOASSERTION` and lists them in the comment.

### Vulnerabilities

`--check-vulnerabilities` searches the [OSV database](https://osv.dev), which includes the GitHub
Advisory Database, for all packages including those for development. **It sends the names and versions
of all packages to osv.dev**, including those of private packages.

The result is added to `dependencies.json` and written to `vulnerabilities.csv`. Packages that are not
published or whose version or dependencies are not known cannot be checked completely. They are listed
on the console and also cause exit code 4, unless you add `--allow-unchecked`, for example because of
local packages. The same applies if packages are missing because of `--max-depth`.
Vulnerabilities of unknown severity always count for `--fail-on-vulnerability`. If OSV cannot be
reached, the exit code is 1.

### Python

- `setup.py` is only read, never run. Values computed by code are reported as unreadable.
- Extras such as `requests[socks]` are listed next to the package. Extras that nobody requests are
  not listed.
- Requirements for all operating systems are listed, because the project may be used on any of them.
- Only PyPI and the configured indexes are queried, also if a project uses others.

If a project uses other package indexes than PyPI, a different package on PyPI can have the same name.
Licenses of packages that can come from such an index are therefore marked as `inferred` and need a
review. With a lock file that names the index of each package, this only applies to those concerned.
The same applies to Cargo projects that use other registries than crates.io, and to .NET projects with
other package sources than nuget.org in `nuget.config`. Sources configured for the user or the computer
are not known.

### .NET

- Project files are only read, never built. `Directory.Build.props`, `Directory.Build.targets`,
  `Directory.Packages.props` and imported files of the project are included.
- Conditions are not evaluated: packages are listed with every version that can apply.
- Packages of test projects have the scope `dev`, analyzers and build tools `build`.
- Dependencies are selected by the target frameworks of all projects in the directory.
- Without `packages.lock.json`, nested dependencies have the lowest version permitted by the package that
  requires them. NuGet can install a higher one if another package requires it.
- Frameworks such as `Microsoft.AspNetCore.App` are part of .NET and not listed. DLL files that a project
  refers to directly are listed with an unknown license.

### PHP

- PHP itself and its extensions (`ext-*`) are not listed. The directory `vendor` is skipped.
- Several licenses of a package are joined with `OR`, because Composer defines that one can be chosen.
- With `composer.lock`, packages that replace or implement others are listed instead of those. Without it,
  interfaces such as `psr/log-implementation` are listed with an unknown version.
- Licenses of packages from other repositories than Packagist are marked as `inferred`.

### Output

Each entry contains, besides name, version and licenses:

- **Scope**, as declared by the direct parent: `runtime`, `optional`, `provided`, `build` or `dev`.
  `--skip-dev` removes only `dev` entries.
- **License source**, that is, how reliable the license is:
  - `declared`: published for this version, or for the version chosen for a version range
  - `detected`: not published, but recognized from a license file in the package
  - `other_version`: published for a different version of the package
  - `inferred`: guessed, for example from a related package; verify manually
  - `unknown`: no license found; verify manually

License expressions such as `MIT OR Apache-2.0` are kept as published. Several licenses separated by
`;` mean that the registry does not state whether all or any of them apply.

A package used several times is listed under each parent, but its own dependencies only once.

The report is an overview, not a legal assessment: versions are only exact with a lock file,
and dependencies below `--max-depth` are not included.

### Python API

```python
from pathlib import Path

from depscan.config import Config
from depscan.dependency_scanner import DependencyScanner
from depscan.utils.logger import Logger

# Configure the scanner
config = Config(
    output_dir=Path("./results"),
    skip_dev_dependencies=False,
    db_path=Path("./dependencies.db"),  # Optional: Use database caching
)

# Create scanner instance
scanner = DependencyScanner(config, Logger())

try:
    # Scan project
    dependencies = scanner.scan_project(Path("/path/to/project"))

    # Export results
    output_file = scanner.export_results(dependencies, "json")

    print(f"Results saved to {output_file}")
finally:
    # Clean up temporary files
    scanner.cleanup()
```

## Database

With `--db-path`, packages are kept in a SQLite database. Use the same one for all projects, so that
shared packages are looked up only once:

```shell
for project in ~/projects/*/; do
  depscan "$project" --db-path ./dependencies.db --output-dir "./results/$(basename "$project")"
done
```

The database also keeps the features of crates on crates.io. Entries are used for 30 days
after they were retrieved, see `--cache-days`. Some requests are still needed, for example
to find the newest version for a range. Packages from directories, branches and tags, snapshots and packages without known license are not stored. `--optimize-db` removes old entries.

Several scans can use the database at the same time, but each needs an output directory of its own.

## Documentation

- [CHANGELOG.md](CHANGELOG.md): what changed in each release
- [CONTRIBUTING.md](CONTRIBUTING.md): testing and submitting changes
- [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md): how to treat each other
- [SECURITY.md](SECURITY.md): reporting vulnerabilities privately

## License

MIT, see [LICENSE](LICENSE). The copyright of each file is in its header or in `REUSE.toml`.

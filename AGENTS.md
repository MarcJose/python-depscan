# Instructions for coding agents

Guidance for AI coding agents working in this repository.

## Project

`depscan` is a Python CLI (3.11+, `src/` layout, alpha) that finds dependency manifests in a
project, extracts the dependencies, looks up their licenses in the package registries, and exports
the result as JSON, CSV, HTML page or SBOM. Supported: npm, Cargo, Maven, Gradle, Python, .NET, PHP.

## Setup and commands

Read [CONTRIBUTING.md](CONTRIBUTING.md) first: branches, commits, sign-off and releases.

```bash
python3 -m venv .venv && . .venv/bin/activate
pip install -e . --group dev

depscan /path/to/project --max-depth 1           # fastest run: direct dependencies only

tools/check.sh                                   # ruff, mypy and pytest
tools/texts.sh                                   # license headers and the English of the texts
tools/security.py                                # secrets, workflows and shell scripts
```

- If an existing `.venv/` fails with `ModuleNotFoundError`, the system Python was probably upgraded
  after it was created. Recreate it.
- Scans need network access, but no package managers.
- Output goes to `./dependency_scan_results` by default, including `scan.log`.

## Checks

The workflows in `.github/workflows/` run the same scripts for every pull request. Do not switch off a
check or skip a test to make them pass, and leave merging, tags and releases to a person.

- **Tests** must run offline, and requests fail unless a test answers them: use the `make_scanner` and
  `make_project` fixtures in `tests/conftest.py`, which serve downloads from a fake dependency graph, or
  replace `requests.get`.
- **mypy** is strict, including `disallow_any_expr`. Convert untyped data with `utils/data.py`
  instead of adding `type: ignore`.
- **ruff** checks the style. Rules that are switched off are listed with reasons in `pyproject.toml`.
- **New files** need an SPDX header, see `REUSE.toml`. Words that Vale does not know go into
  `.vale/styles/config/vocabularies/Depscan/accept.txt`.

## Architecture

All paths are below `src/depscan/`.

| Path | Role |
| --- | --- |
| `main.py` | `main()`: command line (argparse), printed summary and exit codes |
| `dependency_scanner.py` | `DependencyScanner`: file discovery, dependency queue, export |
| `config_loader.py` | Converts configuration files to command line arguments |
| `config.py` | `Config`: plain settings object |
| `exceptions.py` | `DepscanError` and its subclasses |
| `models/dependency.py` | `Dependency`, `License`, `ProjectType` |
| `scanners/` | One `BaseScanner` subclass per ecosystem: `can_handle()` and `scan()` |
| `services/license_service.py` | License lookup: npmjs.org, crates.io, Maven Central |
| `services/archive_service.py` | Reads license files from published packages, in memory only |
| `services/git_service.py` | Reads packages from repositories on GitHub, GitLab and Azure DevOps, and npm archives |
| `services/local_packages.py` | Licenses of npm packages and crates in directories of the project |
| `services/compliance_service.py` | Checks licenses against allowed and denied ones |
| `services/license_decisions.py` | Decisions of people about the licenses of single packages |
| `services/vulnerability_service.py` | Finds vulnerabilities with the OSV database, only on request |
| `services/graph_service.py` | Circular dependencies and packages in several versions |
| `services/report_graph.py` | `Report` and `build_graph()`: every package once, for SBOMs and HTML |
| `services/cyclonedx_service.py`, `spdx_service.py`, `html_service.py` | Output formats |
| `services/export_service.py` | Writes the results; formats are registered in `WRITERS` |
| `services/clone_service.py` | Downloads packages to `<output_dir>/cloned_deps`, removed by `cleanup()` |
| `services/registry_settings.py` | Private registries, Git servers and access data |
| `services/npm_index.py` | Resolves npm aliases, version ranges and tags with the registry |
| `services/crates_index.py` | Indexes of crates.io and private Cargo registries, manifests of crates |
| `services/cargo_features.py` | `CargoGraph`: crates in `Cargo.lock` that the enabled features need |
| `services/cargo_config.py` | Registries in `.cargo/config.toml`, and those that replace others |
| `services/python_index.py` | Simple API of private Python indexes, metadata from wheels |
| `services/pypi_service.py` | Resolves Python versions, reads licenses and requirements from PyPI |
| `services/registry.py` | `Registry`: interface of registries whose metadata is sufficient |
| `services/nuget_registry.py`, `nuget_lock.py` | NuGet feeds and `packages.lock.json` |
| `services/composer_registry.py`, `composer_lock.py` | Composer repositories and `composer.lock` |
| `services/python_lock_files.py` | Lock files of uv, Poetry, PDM and Pipenv, and `pylock.toml` |
| `services/workspace.py` | Modules of the project itself, which are not third-party packages |
| `services/pom_service.py` | Effective POMs: parents, properties, managed versions, BOMs, licenses |
| `services/lock_files.py` | Exact versions and graphs: npm, Yarn, Cargo; versions only: Gradle |
| `services/js_lock_files.py` | `find_npm_lock()`, lock files of pnpm and Bun |
| `services/database_service.py` | Optional SQLite cache (`--db-path`), retries with backoff when locked |
| `utils/archive.py` | Reads single files from archives, with limits |
| `utils/cargo_version.py` | Selects the published version matching a Cargo requirement |
| `utils/nuget_version.py` | Versions, ranges and target frameworks of NuGet |
| `utils/composer_version.py` | Version constraints of Composer |
| `utils/msbuild.py` | Reads .NET project files, without evaluating conditions |
| `utils/xml.py` | Safe XML parsing |
| `utils/npm_config.py` | Registries from `.npmrc` and the files of Yarn |
| `utils/npm_version.py` | Selects the version npm would install for a range |
| `utils/gradle_variables.py` | Variables and version catalogs of Gradle builds |
| `utils/git_url.py` | Finds repository and revision in versions |
| `utils/gradle_version.py` | Order of versions in Gradle |
| `utils/gradle_platforms.py` | Platforms (BOMs) that set versions in Gradle builds |
| `utils/http_client.py` | HTTP client with timeout, retries, rate limits and user agent |
| `utils/cvss.py` | Base score of CVSS 3 vectors |
| `utils/paths.py` | Decides which files a project file may refer to |
| `utils/data.py` | Typed access to JSON and TOML, reading files of limited size |
| `utils/license_text.py` | Detects licenses from the content of license files |
| `utils/spreadsheet.py` | Escapes CSV cells that look like formulas |
| `utils/spdx.py` | License expressions, categories and common license names |
| `utils/python_requirements.py` | Reads Python project files, without running `setup.py` |
| `utils/text.py` | Removes control characters from printed text |
| `utils/urls.py` | Removes credentials from URLs |
| `utils/logger.py` | `Logger` wrapper writing to console and file |

Flow: `scan_project()` globs for manifests, the first scanner whose `can_handle()` matches parses
each one and fetches licenses, then a queue downloads and scans transitive dependencies.
`export_results()` writes the file in the requested format.

Rules for transitive scanning:

- If a lock file exists, `_expand_dependency()` takes the dependencies from it and downloads nothing.
- `CargoGraph` leaves out crates that are never built. It must not miss a used one, so whatever is not certain
  counts as used. Compare changes with `cargo tree --workspace --all-features --target all`.
  All features of the project's crates count, except those of copies, see `Workspace.is_crate_copy()`.
- `scan()` raises `ParseError` if a project file cannot be read. The CLI then exits with 1.
- `scan()` returns only the direct dependencies of one file and never recurses. The queue in
  `scan_project()` does the expansion and enforces `max_depth`. By default, it follows lock files to the
  end and other dependencies up to `DEFAULT_DEPTH`.
- `Dependency` equality and hash use only name, version and type.
- A dependency occurring several times is listed under every parent but expanded only once, at its
  shallowest occurrence. Repeats are copies without nested dependencies (`as_reference()`), which
  keeps cyclic trees finite.
- Python packages are not downloaded: `scan_package()` reads the requirements from PyPI, or from the project
  files in a repository. `read_package()` returns `None` if they cannot be known without running code. Extras are
  resolved when they are requested, because a package is expanded only once for all its users.
- `RegistryScanner` does the same for ecosystems with a `Registry` (NuGet, Composer). Prefer it for new ones.
- `CratesIndex.prefetch()` sends requests in several threads and keeps only versions from crates.io, which never
  change. Do not cache anything of private registries there.
- NuGet dependencies depend on the target frameworks in `NuGetRegistry.frameworks`, so they are not cached.
- Downloaded Gradle artifacts contain a `pom.xml`; `gradle_pom_scanner` parses it and keeps the
  `GRADLE` type.
- Downloads must never build or run third-party code. For Cargo only `Cargo.toml` is read.
- Request npm packages only with `NpmIndex` and Maven artifacts only with `PomService.download()`, which
  select the registry. For NuGet, Composer, Python and Cargo use `RegistrySettings.find_servers()`. Never fall
  back to a public registry after an error of a private one.
- Registries name other addresses, for example for files. Check them with `RegistrySettings.trust()` before a
  request, which also permits to send access data to the same server.
- Tokens come only from environment variables, and `HttpClient` adds them. Never log or export them.
  `Logger` removes the parameters of URLs, which can contain temporary access data.
- Send requests only with `HttpClient`, and read JSON and TOML with `utils/data.py`.
- Names and versions come from foreign files: validate them before using them in paths, URLs or
  commands (`are_valid_coordinates()`, `NPM_NAME`, `CRATE_NAME`, `PYTHON_NAME`).
- Read files that a project file refers to only below `BaseScanner.root`. Lock files, parent POMs and
  Cargo workspaces can also be directly in a directory above, see `is_accessible()`. Check
  paths from project files with `is_relative()` before accessing them. Never search for
  files on disk because of a downloaded one (`published`).
- Symlinks to project or lock files outside of the project are reported as unreadable, unless
  `follow_symlinks` is set. Add new lock files to `LOCK_FILES`.
- Versions can be URLs. Pass them through `strip_credentials()`, since they end up in reports.
- Packages from GitHub, GitLab.com and configured servers (GitHub Enterprise, GitLab, Azure DevOps) are read with `GitService`, without
  `git`. Those from other servers are not downloaded. URLs of npm archives come from foreign projects, so
  only request those that `RegistrySettings.is_trusted_archive()` permits. Never cache packages from branches, tags or directories, or snapshots of Maven,
  see `DependencyScanner._is_changeable()`. Never look up packages from repositories or directories in a
  public registry: it would get to know private names, and can contain a different package.
- Development dependencies of downloaded packages are left out (`published=True`), since package
  managers do not install them.
- Dependencies of inactive Maven profiles of the project are reported as `optional`, those of
  published packages are left out.
- Parse foreign XML only with `utils/xml.py`, never with `xml.etree.ElementTree` parsers.
- The cache stores each package with its direct dependencies and their scopes; the queue expands
  cached packages like downloaded ones. Packages with unknown licenses are not cached.

Rules for license data, which may be used for compliance decisions:

- Only `Workspace` decides which dependencies are modules of the project and therefore left out. It must
  only accept those that the package manager really uses, and whose project file is scanned. In doubt,
  report the dependency: a crafted project could hide it otherwise. Crates and npm packages in directories
  with another license than the project are copies of third-party packages, so they are reported, too.
- Never drop a dependency silently. Report unreadable ones with `_unreadable()`, and record packages
  whose dependencies are unknown in `DependencyScanner.incomplete`. Record the `Scope` instead of
  leaving out entries; only `--skip-dev` removes entries of the project, and only those with scope `dev`.
- Keep license expressions intact: `MIT OR X` is one `License`, never split it. Several `License`
  objects mean that the registry does not say how they relate.
- Set `License.source` truthfully. Everything not published for the version in question is
  `OTHER_VERSION` or `INFERRED`, and placeholders are `UNKNOWN`.

- Never report a package as free of vulnerabilities if it was not checked: `vulnerabilities` is `None`
  then, not an empty list. Query OSV only with exact versions.
- The license check must stay conservative: only `DECLARED` licenses can be allowed, everything
  uncertain is `REVIEW`.
- Decisions apply only to the license for which they were made. They never hide that dependencies are unknown.
- Use `collect_packages()` to list packages without development dependencies. Do not skip subtrees
  yourself, because a package may be expanded only below a development dependency.

- SBOMs must conform to their schemas: use `to_valid_expression()` for licenses and `printable()` for
  text. After changes, validate them with `cyclonedx-python-lib[validation]` and `spdx-tools`.

### Adding an ecosystem

A scanner class alone is not enough:

1. Add the value to `ProjectType`.
2. Implement the scanner in `scanners/` and register it in `DependencyScanner.__init__`.
3. If the registry publishes dependencies, implement `Registry` and `RegistryScanner`, and add them to
   `registries` and `registry_scanners` in `DependencyScanner`. Skip step 5 then.
   Otherwise add the download in `_download_project_file()` and the lookup in `_create_dependency()`.
4. Add it to `PURL_TYPES` in `report_graph.py`, `ECOSYSTEMS` in `VulnerabilityService` and to `LicenseService.resolve_package()`.
5. Add `get_licenses_*` to `LicenseService` and `clone_*` to `CloneService`.

New command line options must also be added to `FLAGS`, `LISTS` or `VALUES` in `config_loader.py`, and to
`RESTRICTED` if they write files, send data or weaken the protection against foreign projects.

## Known pitfalls

Existing defects, not intended behaviour. Do not rely on them or copy the patterns.

- **Versions are estimates without a lock file:** npm, Cargo and Python requirements resolve
  to the version a new installation would use. Maven has no lock files, and
  `bun.lockb` is not supported.
- **Gradle and Maven plugins** are not reported on purpose. Without lock file, Gradle is only imitated:
  platforms (BOMs) apply to nested dependencies, but conflicts between them are not resolved.
- **Packages from registries that are not configured** are looked up in the public one, where a
  different package can have the same name. `_mark_uncertain_licenses()` therefore marks their licenses as `INFERRED`, using the
  configured registries or those in the lock file (`LockFile.is_public()`).
- **Private registries** (`--config`) of Cargo need a sparse index. NuGet feeds need version 3 of the
  protocol, and Composer repositories the format of Composer 2. Artifacts from other Maven repositories
  (for example Google) stay unknown.
- **License detection compares phrases** and does not notice additional terms. `utils/spdx.py` knows
  only common licenses, others need a review.
- **Gradle build files are read with regular expressions,** so only variables with a fixed text are
  resolved. Variables with several values stay unresolved on purpose.
- **.NET:** without lock file, versions of nested packages are not unified like NuGet does, and `Remove`
  items and conditions are ignored, so more packages can be reported than are used.
- **Errors for single dependencies are only logged;** check `scan.log`.

## Conventions

- Line length 100, formatted by ruff, LF line endings.
- Type hints on all functions; Google-style docstrings (`Args:` / `Returns:`), in English.
- Pass the shared `Logger` through constructors; do not use `print()` outside `main()`.
- Pass subprocess arguments as a list, never via a shell.
- Commit messages follow Conventional Commits (`feat: ...`).
- Changes that users notice go into `CHANGELOG.md`, under `Unreleased`.
- No secrets, private paths or personal data in commits, issues and pull requests.

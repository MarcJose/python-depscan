# SPDX-FileCopyrightText: 2025 Marc Jose <marc@hahn-jose.de>
# SPDX-License-Identifier: MIT

"""Command-line interface of the dependency scanner."""

import argparse
import os
import signal
import sys
import traceback
from pathlib import Path
from types import FrameType

import requests

from depscan.config import DEFAULT_DEPTH, MAX_LOCKED_DEPTH, Config
from depscan.config_loader import find_config, load_arguments, load_registries
from depscan.dependency_scanner import DependencyScanner
from depscan.exceptions import DepscanError
from depscan.models.dependency import Dependency, Scope, Severity
from depscan.services.compliance_service import ComplianceService, Finding, Result, write_report
from depscan.services.export_service import WRITERS
from depscan.services.graph_service import find_cycles, find_duplicates
from depscan.services.license_decisions import Decision, load_decisions
from depscan.services.registry_settings import RegistrySettings
from depscan.services.vulnerability_service import VulnerabilityReport, write_vulnerabilities
from depscan.utils.logger import Logger
from depscan.utils.spdx import Category
from depscan.utils.text import printable

SEVERITIES: list[str] = ["low", "medium", "high", "critical"]
FORMATS: list[str] = list(WRITERS)
LOG_LEVELS: list[str] = ["DEBUG", "INFO", "WARNING", "ERROR", "CRITICAL"]
EXIT_FAILURE = 1
EXIT_LICENSE_ISSUE = 3
EXIT_VULNERABILITY = 4
EXIT_CIRCULAR = 5
MAX_LISTED = 10
EXIT_INTERRUPTED = 130


def _interrupt(signum: int, frame: FrameType | None) -> None:
    """Handle termination like Ctrl+C, so that partial results are saved"""
    raise KeyboardInterrupt


class Arguments(argparse.Namespace):
    """Command line arguments"""

    project_path: str
    output_dir: str
    skip_dev: bool
    max_depth: int | None
    format: str
    db_path: str | None
    optimize_db: bool
    cache_days: float
    cache_only: bool
    quiet: bool
    log_level: str
    timeout: float
    rate_limit: float | None
    max_queue_size: int
    follow_symlinks: bool
    ignore_lock_files: bool
    no_license_detection: bool
    allowed_licenses: list[str]
    denied_licenses: list[str]
    license_decisions: list[str]
    decisions: list[Decision]
    fail_on_license_issue: bool
    license_texts: bool
    check_vulnerabilities: bool
    fail_on_vulnerability: str | None
    allow_unchecked: bool
    output_file: str | None
    include_scopes: list[Scope] | None
    fail_on_circular: bool
    exclude: list[str]
    config: str | None
    registries: RegistrySettings


def _split_list(value: str) -> list[str]:
    """Split a comma-separated command line argument"""
    return [entry.strip() for entry in value.split(",") if entry.strip()]


def _print_findings(findings: list[Finding]) -> None:
    """Print a summary of a license check and all packages that are not allowed"""
    counts = ", ".join(
        f"{sum(finding.result is result for finding in findings)} {result}" for result in Result
    )
    print(f"License check: {counts} (without development dependencies)")
    for finding in findings:
        if finding.result is not Result.ALLOWED:
            package = f"{finding.dependency.name}@{finding.dependency.version}"
            print(printable(f"  {str(finding.result).upper()}: {package}: {finding.reason}"))


def _check_licenses(
    args: Arguments, scanner: DependencyScanner, dependencies: list[Dependency]
) -> int:
    """Check licenses if requested and return the exit code"""
    lists = args.allowed_licenses or args.denied_licenses
    if not (lists or args.license_decisions or args.fail_on_license_issue):
        return 0
    service = ComplianceService(args.allowed_licenses, args.denied_licenses, args.decisions)
    findings = service.check(dependencies, scanner.incomplete)
    _print_findings(findings)
    write_report(findings, scanner.config.output_dir / "license_check.csv")
    has_issue = any(finding.result is not Result.ALLOWED for finding in findings)
    # The dependencies of these packages were not checked
    if any(finding.dependency in scanner.cut_off for finding in findings):
        has_issue = True
    return EXIT_LICENSE_ISSUE if args.fail_on_license_issue and has_issue else 0


def _report_vulnerabilities(
    args: Arguments, config: Config, report: VulnerabilityReport, unchecked: set[Dependency]
) -> bool:
    """Print and export vulnerabilities and return whether they reach the given severity"""
    affected = report.affected
    found = [item for package in affected for item in package.vulnerabilities or []]
    packages = f"{len(affected)} of {report.checked}" if affected else str(report.checked)
    print(f"Vulnerabilities: {len(found)} in {packages} checked packages")
    for package in affected:
        print(printable(f"  {package.name}@{package.version} ({package.scope.value}):"))
        for item in package.vulnerabilities or []:
            fixed = f", fixed in {', '.join(item.fixed_versions)}" if item.fixed_versions else ""
            line = f"{item.severity.value.upper()} {item.id}: {item.summary}{fixed}"
            print(f"    {printable(line)}")
    if unchecked:
        names = ", ".join(sorted(f"{package.name}@{package.version}" for package in unchecked))
        print(printable(f"{len(unchecked)} packages could not be checked completely: {names}"))
    write_vulnerabilities(affected, config.output_dir / "vulnerabilities.csv")

    if args.fail_on_vulnerability is None:
        return False
    limit = Severity(args.fail_on_vulnerability).get_rank()
    return any(item.severity.get_rank() >= limit for item in found)


def _split_scopes(value: str) -> list[Scope]:
    """Parse a comma-separated list of scopes"""
    return [Scope(name.lower()) for name in _split_list(value)]


def _print_duplicates(dependencies: list[Dependency]) -> None:
    """Print packages that are needed in several versions"""
    duplicates = find_duplicates(dependencies)
    if duplicates:
        print(f"Packages needed in several versions: {len(duplicates)}")
        for item in duplicates[:MAX_LISTED]:
            print(printable(f"  {item.name}: {', '.join(item.versions)}"))
        if len(duplicates) > MAX_LISTED:
            print(f"  and {len(duplicates) - MAX_LISTED} more, see the HTML report")


def _print_cycles(dependencies: list[Dependency]) -> bool:
    """Print circular dependencies and return whether there are any"""
    cycles = find_cycles(dependencies)
    if cycles:
        print(f"Circular dependencies: {len(cycles)}")
        for cycle in cycles[:MAX_LISTED]:
            names = " -> ".join(f"{package.name}@{package.version}" for package in cycle)
            print(printable(f"  {names}"))
        if len(cycles) > MAX_LISTED:
            print(f"  and {len(cycles) - MAX_LISTED} more, see the HTML report")
    return bool(cycles)


def _print_copyleft(dependencies: list[Dependency]) -> None:
    """Point out packages whose licenses impose obligations beyond attribution"""
    lines = [
        f"  {finding.dependency.name}@{finding.dependency.version}: "
        f"{finding.expression} ({finding.category})"
        for finding in ComplianceService().check(dependencies)
        if finding.category not in (Category.PERMISSIVE, Category.UNKNOWN)
    ]
    if lines:
        print("Packages with copyleft or proprietary licenses:")
        for line in lines:
            print(printable(line))


def _create_parser() -> argparse.ArgumentParser:
    """Define the command line arguments"""
    parser = argparse.ArgumentParser(
        description="Scan project dependencies and fetch license information"
    )

    parser.add_argument("project_path", type=str, help="Path to the project directory to scan")

    parser.add_argument(
        "--output-dir",
        type=str,
        default="./dependency_scan_results",
        help="Directory where scan results will be saved",
    )

    parser.add_argument(
        "--skip-dev",
        action=argparse.BooleanOptionalAction,
        default=False,
        help="Skip development dependencies",
    )

    parser.add_argument(
        "--max-depth",
        type=int,
        help="Maximum depth for dependency scanning (default: lock files are followed to the end, "
        f"other dependencies up to depth {DEFAULT_DEPTH})",
    )

    parser.add_argument(
        "--format",
        type=str,
        choices=FORMATS,
        default="json",
        help="Output format",
    )

    parser.add_argument(
        "--db-path", type=str, help="Path to SQLite database for caching dependencies"
    )

    parser.add_argument(
        "--cache-days",
        type=float,
        default=30,
        help="Maximum age of cached data in days, 0 to update everything",
    )

    parser.add_argument(
        "--cache-only",
        action=argparse.BooleanOptionalAction,
        default=False,
        help="Send no requests, so that everything missing in the database is reported as unknown",
    )

    parser.add_argument(
        "--quiet",
        action=argparse.BooleanOptionalAction,
        default=False,
        help="Write the progress and warnings only to scan.log, not to the terminal",
    )

    parser.add_argument(
        "--optimize-db",
        action=argparse.BooleanOptionalAction,
        default=False,
        help="Optimize the database after scanning (reduces size and improves performance)",
    )

    parser.add_argument(
        "--log-level",
        type=str.upper,
        choices=LOG_LEVELS,
        default="INFO",
        help="Logging level",
    )

    parser.add_argument(
        "--timeout", type=float, default=30, help="Timeout per network request in seconds"
    )

    parser.add_argument(
        "--rate-limit",
        type=float,
        help="Maximum requests per second and host (crates.io is always limited to 1)",
    )

    parser.add_argument(
        "--max-queue-size",
        type=int,
        default=10000,
        help="Maximum number of dependencies waiting to be expanded",
    )

    parser.add_argument(
        "--follow-symlinks",
        action=argparse.BooleanOptionalAction,
        default=False,
        help="Search symlinked directories for project files",
    )

    parser.add_argument(
        "--ignore-lock-files",
        action=argparse.BooleanOptionalAction,
        default=False,
        help="Use the versions from project files instead of the exact ones from lock files",
    )

    parser.add_argument(
        "--no-license-detection",
        action="store_true",
        help="Do not search packages without published license for license files",
    )

    no_licenses: list[str] = []
    parser.add_argument(
        "--allowed-licenses",
        type=_split_list,
        default=no_licenses,
        metavar="LIST",
        help="Comma-separated SPDX identifiers, e.g. MIT,Apache-2.0,BSD-*; others are denied",
    )

    parser.add_argument(
        "--denied-licenses",
        type=_split_list,
        default=no_licenses,
        metavar="LIST",
        help="Comma-separated SPDX identifiers, e.g. GPL-*,AGPL-*",
    )

    parser.add_argument(
        "--license-decisions",
        type=_split_list,
        default=no_licenses,
        metavar="LIST",
        help="Comma-separated paths of YAML or TOML files with decisions about the licenses of "
        "single packages",
    )

    parser.add_argument(
        "--fail-on-license-issue",
        action=argparse.BooleanOptionalAction,
        default=False,
        help="Exit with code 3 if a license is denied, needs a review or requires an action, or "
        "if packages are missing because of --max-depth",
    )

    parser.add_argument(
        "--license-texts",
        action=argparse.BooleanOptionalAction,
        default=False,
        help="Collect the license files of all packages in THIRD_PARTY_LICENSES.txt",
    )

    parser.add_argument(
        "--include-scopes",
        type=_split_scopes,
        metavar="LIST",
        help="Comma-separated scopes to report: runtime, optional, provided, build, dev. Others "
        "are left out together with everything only they need",
    )

    parser.add_argument(
        "--fail-on-circular",
        action=argparse.BooleanOptionalAction,
        default=False,
        help="Exit with code 5 if there are circular dependencies",
    )

    parser.add_argument(
        "--output-file",
        metavar="PATH",
        help="File for the scan results, by default a file in the output directory",
    )

    parser.add_argument(
        "--check-vulnerabilities",
        action=argparse.BooleanOptionalAction,
        default=False,
        help="Search the OSV database for known vulnerabilities. This sends the names and versions "
        "of all packages to osv.dev",
    )

    parser.add_argument(
        "--fail-on-vulnerability",
        nargs="?",
        type=str.lower,
        choices=SEVERITIES,
        const=SEVERITIES[0],
        metavar="SEVERITY",
        help="Exit with code 4 if there is a vulnerability of this severity (low, medium, high, "
        "critical; default: low) or higher, or if packages could not be checked. Implies "
        "--check-vulnerabilities",
    )

    parser.add_argument(
        "--allow-unchecked",
        action=argparse.BooleanOptionalAction,
        default=False,
        help="Do not fail because of packages that could not be checked for vulnerabilities, such "
        "as local or private ones",
    )

    no_patterns: list[str] = []
    parser.add_argument(
        "--exclude",
        type=_split_list,
        default=no_patterns,
        metavar="LIST",
        help="Comma-separated patterns of files and directories that are not searched, relative to "
        "the project, e.g. examples,tests/data,*.csproj",
    )

    parser.add_argument(
        "--config",
        metavar="PATH",
        help="YAML or TOML file with settings, by default .depscan.yml or the section "
        "[tool.depscan] of pyproject.toml in the current directory",
    )

    return parser


def _parse_arguments(parser: argparse.ArgumentParser) -> Arguments:
    """Parse the command line, which takes precedence over the configuration file"""
    args = parser.parse_args(namespace=Arguments())
    registries = RegistrySettings()
    try:
        path = Path(args.config) if args.config else find_config(Path.cwd())
        is_check = args.fail_on_license_issue or args.fail_on_circular
        if path and not args.config and (is_check or args.fail_on_vulnerability is not None):
            # The current directory can be that of a foreign project, which could disable the check
            print(f"Not using {path}, because a check is requested. Name it with --config")
            path = None
        if path is None:
            args.registries = registries
            return args
        if args.config:
            registries = load_registries(path, os.environ)
        settings = load_arguments(path, is_explicit=bool(args.config))
    except DepscanError as e:
        parser.error(printable(str(e)))
    print(f"Using the settings from {path}")
    args = parser.parse_args([*settings, *sys.argv[1:]], namespace=Arguments())
    args.registries = registries
    return args


def main() -> int:
    """
    Main entry point

    Returns:
        Exit code: 0 on success, 1 if the scan failed or a project file could not be read,
        3 if a license is denied, needs a review or requires an action and
        --fail-on-license-issue is set,
        5 if there are circular dependencies and --fail-on-circular is set,
        4 if there is a vulnerability and --fail-on-vulnerability is set,
        130 if it was interrupted
    """
    parser = _create_parser()
    args = _parse_arguments(parser)
    args.decisions = []

    # Create configuration
    try:
        for path in args.license_decisions:
            args.decisions += load_decisions(Path(path))
        config = Config(
            output_dir=Path(args.output_dir),
            skip_dev_dependencies=args.skip_dev,
            max_depth=args.max_depth,
            timeout=args.timeout,
            db_path=Path(args.db_path) if args.db_path else None,
            rate_limit=args.rate_limit,
            max_queue_size=args.max_queue_size,
            follow_symlinks=args.follow_symlinks,
            use_lock_files=not args.ignore_lock_files,
            detect_licenses=not args.no_license_detection,
            include_scopes=args.include_scopes,
            exclude=args.exclude,
            registries=args.registries,
            cache_days=args.cache_days,
            cache_only=args.cache_only,
        )
    except DepscanError as e:
        parser.error(printable(str(e)))

    # Increase recursion limits
    sys.setrecursionlimit(max(1000, (args.max_depth or MAX_LOCKED_DEPTH) * 5))
    signal.signal(signal.SIGTERM, _interrupt)

    # Set up logger
    try:
        logger = Logger(
            args.log_level, log_file=config.output_dir / "scan.log", is_quiet=args.quiet
        )
        scanner = DependencyScanner(config, logger)
    except OSError as e:
        print(f"Cannot write results: {e}", file=sys.stderr)
        return EXIT_FAILURE

    exit_code = 0

    try:
        # Scan project
        dependencies = scanner.scan_project(Path(args.project_path))

        print(f"Found {len(dependencies)} dependencies")

        # Before the export, which contains the vulnerabilities
        vulnerability_check = args.check_vulnerabilities or args.fail_on_vulnerability is not None
        check_failed = False
        report = VulnerabilityReport([], [], 0)
        if vulnerability_check and not scanner.interrupted:
            try:
                report = scanner.vulnerability_service.check(dependencies)
            except (requests.RequestException, ValueError) as e:
                # The other results are still useful
                check_failed = True
                print(f"Error checking vulnerabilities: {e}", file=sys.stderr)

        # Export results
        # Also without dependencies, since the file could be that of an earlier scan
        output_file = scanner.export_results(
            dependencies, args.format, Path(args.output_file) if args.output_file else None
        )
        print(f"Results saved to {output_file}")

        if scanner.incomplete:
            print(
                f"The dependencies of {len(scanner.incomplete)} packages could not be determined, "
                "see scan.log",
                file=sys.stderr,
            )
        if scanner.cut_off:
            limit = f"--max-depth {args.max_depth}"
            if args.max_depth is None:
                limit = "the default depth without lock file, see --max-depth"
            print(
                f"The dependencies of {len(scanner.cut_off)} packages are missing because of "
                f"{limit}",
                file=sys.stderr,
            )
        if scanner.excluded:
            print(f"{len(scanner.excluded)} packages were left out because of their scope")
        if scanner.excluded_paths:
            names = ", ".join(str(path) for path in scanner.excluded_paths)
            print(printable(f"Not searched because of --exclude: {names}"))
        _print_duplicates(dependencies)
        has_cycles = _print_cycles(dependencies)
        _print_copyleft(dependencies)
        exit_code = _check_licenses(args, scanner, dependencies)
        if args.fail_on_circular and has_cycles:
            exit_code = exit_code or EXIT_CIRCULAR
        if vulnerability_check and not scanner.interrupted and not check_failed:
            unchecked = {*report.unchecked, *scanner.incomplete}
            has_issue = _report_vulnerabilities(args, config, report, unchecked)
            if args.fail_on_vulnerability is not None and not args.allow_unchecked:
                has_issue = has_issue or bool(unchecked or scanner.cut_off)
            exit_code = EXIT_VULNERABILITY if has_issue else exit_code

        if args.license_texts and not scanner.interrupted:
            texts_file, missing = scanner.export_license_texts(dependencies)
            print(f"License texts saved to {texts_file}")
            if missing:
                names = ", ".join(f"{dep.name}@{dep.version}" for dep in missing)
                print(printable(f"{len(missing)} packages contain no license file: {names}"))

        if scanner.interrupted:
            print("Scan interrupted, the results are incomplete.", file=sys.stderr)
            exit_code = EXIT_INTERRUPTED
        elif scanner.failed_files:
            names = ", ".join(str(path) for path in scanner.failed_files)
            print(f"The results are incomplete, could not read: {names}", file=sys.stderr)
            exit_code = EXIT_FAILURE
        elif check_failed:
            exit_code = EXIT_FAILURE

    except KeyboardInterrupt:
        exit_code = EXIT_INTERRUPTED
    except Exception as e:
        print(f"Error scanning project: {e}", file=sys.stderr)
        traceback.print_exc()  # Print the full stack trace
        exit_code = EXIT_FAILURE
    finally:
        # Clean up temporary files
        scanner.cleanup()

        # Optimize database if requested
        if args.optimize_db and config.db_path and scanner.db_service:
            print("Optimizing database...")
            scanner.db_service.optimize_database()

    return exit_code


if __name__ == "__main__":
    sys.exit(main())

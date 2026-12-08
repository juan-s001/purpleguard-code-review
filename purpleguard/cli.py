"""PurpleGuard CLI entrypoint."""

from __future__ import annotations

import argparse
from pathlib import Path
import sys
from typing import Sequence

from purpleguard import __version__
from purpleguard.baseline import apply_baseline, create_baseline, load_baseline
from purpleguard.discovery import discover_files
from purpleguard.engines.registry import get_all_engines, run_scan
from purpleguard.engines.sca import discover_components, generate_sbom
from purpleguard.gate import (
    EXIT_CONFIG_OR_GUARDRAIL_ERROR,
    EXIT_INTERNAL_ERROR,
    EXIT_PASS,
    GatePolicy,
    evaluate_gate,
)
from purpleguard.guardrails import GuardrailViolation
from purpleguard.models import Severity
from purpleguard.reporters import format_json, format_markdown, format_sarif, format_terminal


def _parse_csv(raw: str | None) -> list[str] | None:
    if not raw:
        return None
    return [item.strip().lower() for item in raw.split(",") if item.strip()]


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="purpleguard",
        description="PurpleGuard — Local-first unified application security CLI.",
    )
    parser.add_argument("--version", action="version", version=f"purpleguard {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)

    # purpleguard engines
    sub.add_parser("engines", help="List all seven security engines and their status.")

    # purpleguard scan
    scan_p = sub.add_parser("scan", help="Scan a repository, file, or local target.")
    scan_p.add_argument("target", type=Path, help="Path to repository or file to scan.")
    scan_p.add_argument("--engines", type=str, default=None, help="Comma-separated engines to run.")
    scan_p.add_argument(
        "--exclude-engines", type=str, default=None, help="Comma-separated engines to exclude."
    )
    scan_p.add_argument(
        "--format",
        choices=("terminal", "json", "sarif", "markdown"),
        default="terminal",
        help="Output report format.",
    )
    scan_p.add_argument("--output", "-o", type=Path, default=None, help="Write report to file.")
    scan_p.add_argument("--baseline", type=Path, default=None, help="Baseline file path.")
    scan_p.add_argument("--config", type=Path, default=None, help="Path to purpleguard.toml config file.")
    scan_p.add_argument(
        "--diff",
        dest="diff_base",
        type=str,
        default=None,
        help="Scan only files changed relative to git ref (e.g., --diff main).",
    )
    scan_p.add_argument(
        "--osv-db",
        type=Path,
        default=None,
        help="Path to local OSV advisory JSON file or directory for offline SCA.",
    )
    scan_p.add_argument(
        "--git-history",
        action="store_true",
        default=None,
        help="Scan git commit history for deleted/historical leaked secrets.",
    )
    scan_p.add_argument(
        "--git-max-commits",
        type=int,
        default=None,
        help="Maximum number of recent commits to scan with --git-history (default: 100).",
    )
    scan_p.add_argument(
        "--import-sarif",
        action="append",
        type=Path,
        default=[],
        help="Import external SARIF 2.1.0 report(s) (Semgrep, Gitleaks, Checkov, Trivy) into correlation & gate.",
    )
    scan_p.add_argument(
        "--fail-on",
        choices=("critical", "high", "medium", "low", "info"),
        default=None,
        help="Minimum severity that fails the CI gate (default: high or purpleguard.toml gate.fail_on).",
    )
    scan_p.add_argument(
        "--min-risk-score",
        type=float,
        default=None,
        help="Optional minimum risk_score (severity * confidence) that fails the CI gate.",
    )
    scan_p.add_argument("--dast-url", type=str, default=None, help="DAST target URL (localhost-only by default).")
    scan_p.add_argument(
        "--dast-allow-remote",
        action="store_true",
        default=False,
        help="Explicitly allow non-localhost DAST targets.",
    )
    scan_p.add_argument(
        "--iast-test-mode",
        action="store_true",
        default=False,
        help="Explicit test-mode opt-in for IAST (still blocked in production).",
    )
    scan_p.add_argument("--pentest-scope", type=Path, default=None, help="Signed pentest scope JSON file.")
    scan_p.add_argument("--pentest-key", type=str, default=None, help="Hex verification key for pentest scope.")

    # purpleguard baseline create
    base_p = sub.add_parser("baseline", help="Manage unified baselines.")
    base_sub = base_p.add_subparsers(dest="baseline_cmd", required=True)
    create_p = base_sub.add_parser("create", help="Create a baseline file from current findings.")
    create_p.add_argument("target", type=Path, help="Path to repository or file to scan.")
    create_p.add_argument("--output", "-o", type=Path, default=Path(".purpleguard-baseline.json"))
    create_p.add_argument("--engines", type=str, default=None, help="Comma-separated engines to run.")
    create_p.add_argument("--reason", type=str, default="Initial baseline", help="Baseline entry reason.")

    # purpleguard sbom
    sbom_p = sub.add_parser("sbom", help="Generate a local CycloneDX or SPDX SBOM from lockfiles.")
    sbom_p.add_argument("target", type=Path, help="Path to repository or lockfile.")
    sbom_p.add_argument(
        "--format",
        choices=("cyclonedx", "spdx"),
        default="cyclonedx",
        help="SBOM format (default: cyclonedx).",
    )
    sbom_p.add_argument("--output", "-o", type=Path, default=None, help="Write SBOM JSON to file.")

    return parser


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(list(argv) if argv is not None else None)

    if args.command == "engines":
        for eng in get_all_engines():
            print(f"{eng.engine_id:10s} [{eng.status.value:5s}]  {eng.description}")
        return EXIT_PASS

    if args.command == "baseline" and args.baseline_cmd == "create":
        if not args.target.exists():
            print(f"Error: target not found: {args.target}", file=sys.stderr)
            return EXIT_CONFIG_OR_GUARDRAIL_ERROR
        try:
            report = run_scan(
                target=args.target,
                selected_engines=_parse_csv(args.engines),
            )
            create_baseline(report.findings, args.output, reason=args.reason)
            print(f"Created baseline with {len(report.findings)} finding(s) at {args.output}")
            return EXIT_PASS
        except GuardrailViolation as exc:
            print(f"Guardrail error: {exc}", file=sys.stderr)
            return EXIT_CONFIG_OR_GUARDRAIL_ERROR

    if args.command == "sbom":
        if not args.target.exists():
            print(f"Error: target not found: {args.target}", file=sys.stderr)
            return EXIT_CONFIG_OR_GUARDRAIL_ERROR
        files = discover_files(args.target)
        components = discover_components(args.target, files)
        sbom_json = generate_sbom(
            components,
            fmt=args.format,
            target_name=args.target.resolve().name,
        )
        if args.output is not None:
            args.output.parent.mkdir(parents=True, exist_ok=True)
            args.output.write_text(sbom_json, encoding="utf-8")
            print(f"Wrote {args.format} SBOM with {len(components)} component(s) to {args.output}")
        else:
            sys.stdout.write(sbom_json)
        return EXIT_PASS

    if args.command == "scan":
        if not args.target.exists():
            print(f"Error: target not found: {args.target}", file=sys.stderr)
            return EXIT_CONFIG_OR_GUARDRAIL_ERROR

        try:
            report = run_scan(
                target=args.target,
                selected_engines=_parse_csv(args.engines),
                exclude_engines=_parse_csv(args.exclude_engines),
                dast_target_url=args.dast_url,
                dast_allow_remote=args.dast_allow_remote,
                iast_enabled=args.iast_test_mode,
                pentest_scope_path=args.pentest_scope,
                pentest_key_hex=args.pentest_key,
                config_path=args.config,
                diff_base=args.diff_base,
                sca_advisory_db=args.osv_db,
                scan_git_history=args.git_history,
                git_max_commits=args.git_max_commits,
                import_sarif_paths=args.import_sarif,
            )
        except GuardrailViolation as exc:
            print(f"Guardrail violation: {exc}", file=sys.stderr)
            return EXIT_CONFIG_OR_GUARDRAIL_ERROR

        baseline_res = None
        if args.baseline is not None:
            if not args.baseline.exists():
                print(f"Error: baseline file not found: {args.baseline}", file=sys.stderr)
                return EXIT_CONFIG_OR_GUARDRAIL_ERROR
            entries = load_baseline(args.baseline)
            baseline_res = apply_baseline(report.findings, entries)

        fail_on_sev = (
            Severity.from_str(args.fail_on)
            if args.fail_on is not None
            else (report.config.fail_on or Severity.HIGH)
        )
        min_risk = (
            args.min_risk_score
            if args.min_risk_score is not None
            else report.config.min_risk_score
        )
        policy = GatePolicy(
            fail_on_severity=fail_on_sev,
            min_risk_score=min_risk,
        )
        gate_res = evaluate_gate(report.findings, policy)

        if args.format == "terminal":
            rendered = format_terminal(report, gate_res, baseline_res)
        elif args.format == "json":
            rendered = format_json(report, gate_res, baseline_res)
        elif args.format == "sarif":
            rendered = format_sarif(report)
        else:
            rendered = format_markdown(report, gate_res, baseline_res)

        if args.output is not None:
            args.output.parent.mkdir(parents=True, exist_ok=True)
            args.output.write_text(rendered, encoding="utf-8")
        else:
            sys.stdout.write(rendered)

        if report.errors and gate_res.exit_code == EXIT_PASS:
            return EXIT_INTERNAL_ERROR
        return gate_res.exit_code

    return EXIT_CONFIG_OR_GUARDRAIL_ERROR


if __name__ == "__main__":
    raise SystemExit(main())

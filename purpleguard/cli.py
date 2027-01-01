"""PurpleGuard CLI entrypoint."""

from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import sys
from typing import Sequence

from purpleguard import __version__
from purpleguard.baseline import apply_baseline, create_baseline, load_baseline
from purpleguard.ci_comment import publish_ci_comments
from purpleguard.discovery import discover_files
from purpleguard.engines.pentest import (
    create_signed_scope,
    generate_engagement_plan,
    record_manual_finding,
    render_plan_markdown,
    run_targeted_retest,
)
from purpleguard.engines.registry import get_all_engines, run_scan
from purpleguard.engines.sca import discover_components, generate_sbom
from purpleguard.gate import (
    EXIT_CONFIG_OR_GUARDRAIL_ERROR,
    EXIT_INTERNAL_ERROR,
    EXIT_PASS,
    GatePolicy,
    evaluate_gate,
)
from purpleguard.guardrails import GuardrailViolation, validate_pentest_scope
from purpleguard.models import Severity
from purpleguard.osv_sync import DEFAULT_OSV_CACHE_DIR, SUPPORTED_ECOSYSTEMS, sync_osv_ecosystems
from purpleguard.reporters import (
    format_gitlab_sast,
    format_json,
    format_markdown,
    format_sarif,
    format_terminal,
)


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
        choices=("terminal", "json", "sarif", "gitlab-sast", "markdown"),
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
        "--dast-max-requests",
        type=int,
        default=40,
        help="Maximum non-destructive HTTP probe requests for DAST (default: 40).",
    )
    scan_p.add_argument(
        "--iast-test-mode",
        action="store_true",
        default=False,
        help="Explicit test-mode opt-in for IAST (still blocked in production).",
    )
    scan_p.add_argument(
        "--iast-observations",
        type=Path,
        default=None,
        help="Path to IAST runtime observations JSON (default: <target>/.purpleguard-iast.json).",
    )
    scan_p.add_argument("--pentest-scope", type=Path, default=None, help="Signed pentest scope JSON file.")
    scan_p.add_argument("--pentest-key", type=str, default=None, help="Hex verification key for pentest scope.")
    scan_p.add_argument("--pentest-ledger", type=Path, default=None, help="Manual pentest findings ledger JSON.")
    scan_p.add_argument(
        "--exclude-tests",
        action="store_true",
        default=False,
        help="Skip common test directories (tests/, test/, spec/) and test_* files to reduce first-run noise.",
    )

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

    # purpleguard pentest {sign-scope, plan, record, retest}
    pt_p = sub.add_parser("pentest", help="Assisted human-in-the-loop pentest workflow (signed scope required).")
    pt_sub = pt_p.add_subparsers(dest="pentest_cmd", required=True)

    sign_p = pt_sub.add_parser("sign-scope", help="Create a signed pentest scope file (asymmetric SSH-ED25519 or HMAC-SHA256).")
    sign_p.add_argument("--targets", required=True, help="Comma-separated authorized target origins (e.g. http://127.0.0.1:8080).")
    sign_p.add_argument("--methods", default="GET,HEAD,OPTIONS", help="Comma-separated allowed HTTP methods.")
    sign_p.add_argument("--signer", required=True, help="Authorized signer identity (email/name).")
    sign_p.add_argument("--valid-hours", type=int, default=24, help="Scope validity duration in hours (1-168).")
    sign_p.add_argument("--ssh-key", type=Path, default=None, help="Path to SSH Ed25519 private key for asymmetric signing (recommended).")
    sign_p.add_argument("--key", default=None, help="Hex HMAC-SHA256 signing key (symmetric fallback).")
    sign_p.add_argument("--key-id", default=None, help="Optional key identifier (defaults to key SHA-256 fingerprint).")
    sign_p.add_argument("--output", "-o", type=Path, default=Path("pentest-scope.json"))

    plan_p = pt_sub.add_parser("plan", help="Generate an OWASP WSTG assisted pentest plan.")
    plan_p.add_argument("target", type=Path, help="Repository path to analyze for attack surface.")
    plan_p.add_argument("--scope", type=Path, required=True, help="Signed pentest scope JSON.")
    plan_p.add_argument("--key", type=str, default=None, help="Hex HMAC verification key (or $PURPLEGUARD_SCOPE_KEY).")
    plan_p.add_argument("--allowed-signers", type=Path, default=None, help="OpenSSH allowed_signers file for SSH-ED25519 scopes (or $PURPLEGUARD_ALLOWED_SIGNERS).")
    plan_p.add_argument("--format", choices=("markdown", "json"), default="markdown")
    plan_p.add_argument("--output", "-o", type=Path, default=None)

    rec_p = pt_sub.add_parser("record", help="Record a human-verified manual finding into an engagement ledger.")
    rec_p.add_argument("--ledger", type=Path, required=True, help="Engagement ledger JSON path.")
    rec_p.add_argument("--title", required=True)
    rec_p.add_argument("--cwe", required=True)
    rec_p.add_argument("--severity", choices=("critical", "high", "medium", "low", "info"), default="high")
    rec_p.add_argument("--summary", required=True)
    rec_p.add_argument("--remediation", required=True)
    rec_p.add_argument("--endpoint", default=None)
    rec_p.add_argument("--parameter", default=None)
    rec_p.add_argument("--path", default=None)
    rec_p.add_argument("--line", type=int, default=None)
    rec_p.add_argument("--tester", default="operator")

    rt_p = pt_sub.add_parser("retest", help="Safely retest previously reported DAST findings against a signed-scope target.")
    rt_p.add_argument("--previous-report", type=Path, required=True, help="Previous PurpleGuard JSON report.")
    rt_p.add_argument("--url", required=True, help="Target URL (must be in signed scope).")
    rt_p.add_argument("--scope", type=Path, required=True, help="Signed pentest scope JSON.")
    rt_p.add_argument("--key", type=str, default=None, help="Hex HMAC verification key (or $PURPLEGUARD_SCOPE_KEY).")
    rt_p.add_argument("--allowed-signers", type=Path, default=None, help="OpenSSH allowed_signers file for SSH-ED25519 scopes (or $PURPLEGUARD_ALLOWED_SIGNERS).")
    rt_p.add_argument("--allow-remote", action="store_true", default=False)
    rt_p.add_argument("--output", "-o", type=Path, default=None)

    # purpleguard osv-sync
    osv_p = sub.add_parser(
        "osv-sync",
        help="Download official OSV.dev bulk advisories into a local offline cache (explicit opt-in; scan stays 100%% offline).",
    )
    osv_p.add_argument(
        "--ecosystems",
        default="PyPI,npm,Go",
        help=f"Comma-separated ecosystems to sync (supported: {', '.join(SUPPORTED_ECOSYSTEMS)}).",
    )
    osv_p.add_argument(
        "--output",
        "-o",
        type=Path,
        default=DEFAULT_OSV_CACHE_DIR,
        help=f"Local cache directory for compact offline OSV bundles (default: {DEFAULT_OSV_CACHE_DIR}).",
    )
    osv_p.add_argument(
        "--from-zip",
        type=Path,
        default=None,
        help="Import from a local OSV bulk all.zip archive (air-gapped/offline mode; single ecosystem only).",
    )
    osv_p.add_argument(
        "--timeout",
        type=int,
        default=60,
        help="HTTP download timeout in seconds per ecosystem (default: 60).",
    )

    # purpleguard ci-comment
    cc_p = sub.add_parser(
        "ci-comment",
        help="Post/update/resolve inline PurpleGuard comments on GitLab MRs or GitHub PRs.",
    )
    cc_p.add_argument("--report", type=Path, required=True, help="PurpleGuard JSON report path.")
    cc_p.add_argument("--platform", choices=("gitlab", "github"), default=None)
    cc_p.add_argument("--pr-number", type=str, default=None, help="Explicit MR IID or PR number.")
    cc_p.add_argument("--dry-run", action="store_true", default=False, help="Print planned actions without network calls.")

    # purpleguard init
    init_p = sub.add_parser(
        "init",
        help="Write a starter commented purpleguard.toml configuration file.",
    )
    init_p.add_argument(
        "--output",
        type=Path,
        default=Path("purpleguard.toml"),
        help="Output config path (default: purpleguard.toml).",
    )
    init_p.add_argument(
        "--force",
        action="store_true",
        default=False,
        help="Overwrite an existing config file.",
    )

    return parser


_STARTER_CONFIG = """\
# PurpleGuard configuration (zero-dependency TOML, Python 3.11+ tomllib).
# Docs: https://github.com/juan-s001/purpleguard-code-review#configuring-rules-purpleguardtoml

[gate]
fail_on = "high"

[sast]
# disable = ["sast.cwe-489.debug-enabled"]

[sast.per_file_ignores]
# Prefer explicit per-rule IDs over "*".
# "tests/fixtures/**" = ["sast.cwe-089.sql-injection"]

[sast.custom]
# extra_sql_sinks = ["db.raw_query"]
# extra_path_sanitizers = ["clean_filename"]
"""


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(list(argv) if argv is not None else None)

    if args.command == "init":
        out_path: Path = args.output
        if out_path.exists() and not args.force:
            print(
                f"Error: {out_path} already exists (pass --force to overwrite).",
                file=sys.stderr,
            )
            return EXIT_CONFIG_OR_GUARDRAIL_ERROR
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(_STARTER_CONFIG, encoding="utf-8")
        print(f"Wrote starter PurpleGuard config to {out_path}")
        print("Next steps:")
        print("  1. purpleguard scan . --config purpleguard.toml --fail-on high")
        print("  2. purpleguard osv-sync   # optional: full offline OSV CVE coverage")
        print("  3. purpleguard baseline create . -o .purpleguard-baseline.json")
        return EXIT_PASS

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

    if args.command == "pentest":
        try:
            if args.pentest_cmd == "sign-scope":
                create_signed_scope(
                    targets=[t.strip() for t in args.targets.split(",") if t.strip()],
                    allowed_methods=[m.strip() for m in args.methods.split(",") if m.strip()],
                    signer=args.signer,
                    valid_hours=args.valid_hours,
                    key_hex=args.key,
                    ssh_key_path=args.ssh_key,
                    output_path=args.output,
                    key_id=args.key_id,
                )
                print(f"Wrote signed pentest scope to {args.output}")
                return EXIT_PASS

            if args.pentest_cmd == "plan":
                key = args.key or os.environ.get("PURPLEGUARD_SCOPE_KEY")
                allowed_signers = args.allowed_signers or (
                    Path(os.environ["PURPLEGUARD_ALLOWED_SIGNERS"])
                    if os.environ.get("PURPLEGUARD_ALLOWED_SIGNERS")
                    else None
                )
                scope = validate_pentest_scope(
                    args.scope,
                    key_hex=key,
                    allowed_signers_path=allowed_signers,
                )
                files = discover_files(args.target)
                static_report = run_scan(args.target, selected_engines=["sast", "secrets", "iac", "sca"])
                plan = generate_engagement_plan(
                    target=args.target,
                    files=files,
                    static_findings=static_report.findings,
                    scope=scope,
                )
                rendered = (
                    json.dumps(plan, indent=2) + "\n"
                    if args.format == "json"
                    else render_plan_markdown(plan)
                )
                if args.output is not None:
                    args.output.parent.mkdir(parents=True, exist_ok=True)
                    args.output.write_text(rendered, encoding="utf-8")
                else:
                    sys.stdout.write(rendered)
                return EXIT_PASS

            if args.pentest_cmd == "record":
                entry = record_manual_finding(
                    ledger_path=args.ledger,
                    title=args.title,
                    cwe=args.cwe,
                    severity=Severity.from_str(args.severity),
                    summary=args.summary,
                    remediation=args.remediation,
                    endpoint=args.endpoint,
                    parameter=args.parameter,
                    path=args.path,
                    start_line=args.line,
                    tester=args.tester,
                )
                print(f"Recorded manual finding {entry['fingerprint']} in {args.ledger}")
                return EXIT_PASS

            if args.pentest_cmd == "retest":
                key = args.key or os.environ.get("PURPLEGUARD_SCOPE_KEY")
                allowed_signers = args.allowed_signers or (
                    Path(os.environ["PURPLEGUARD_ALLOWED_SIGNERS"])
                    if os.environ.get("PURPLEGUARD_ALLOWED_SIGNERS")
                    else None
                )
                retest = run_targeted_retest(
                    previous_report_path=args.previous_report,
                    target_url=args.url,
                    scope_path=args.scope,
                    key_hex=key,
                    allowed_signers_path=allowed_signers,
                    allow_remote=args.allow_remote,
                )
                rendered = json.dumps(retest, indent=2) + "\n"
                if args.output is not None:
                    args.output.parent.mkdir(parents=True, exist_ok=True)
                    args.output.write_text(rendered, encoding="utf-8")
                else:
                    sys.stdout.write(rendered)
                return EXIT_PASS
        except GuardrailViolation as exc:
            print(f"Guardrail violation: {exc}", file=sys.stderr)
            return EXIT_CONFIG_OR_GUARDRAIL_ERROR

    if args.command == "osv-sync":
        try:
            ecos = _parse_csv(args.ecosystems) or []
            summary = sync_osv_ecosystems(
                ecosystems=ecos,
                output_dir=args.output,
                from_zip=args.from_zip,
                timeout=args.timeout,
            )
            print(
                f"Synced {summary['total_advisories']} offline OSV advisory record(s) "
                f"for {', '.join(summary['ecosystems'].keys())} -> {summary['output_dir']}"
            )
            return EXIT_PASS
        except (ValueError, OSError) as exc:
            print(f"OSV sync error: {exc}", file=sys.stderr)
            return EXIT_CONFIG_OR_GUARDRAIL_ERROR

    if args.command == "ci-comment":
        try:
            res = publish_ci_comments(
                report_path=args.report,
                platform=args.platform,
                dry_run=args.dry_run,
                pr_number=args.pr_number,
            )
            sys.stdout.write(json.dumps(res, indent=2) + "\n")
            return EXIT_PASS
        except GuardrailViolation as exc:
            print(f"Guardrail violation: {exc}", file=sys.stderr)
            return EXIT_CONFIG_OR_GUARDRAIL_ERROR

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
                dast_max_requests=args.dast_max_requests,
                iast_enabled=args.iast_test_mode,
                iast_observations_path=args.iast_observations,
                pentest_scope_path=args.pentest_scope,
                pentest_key_hex=args.pentest_key,
                pentest_ledger_path=args.pentest_ledger,
                config_path=args.config,
                diff_base=args.diff_base,
                sca_advisory_db=args.osv_db,
                scan_git_history=args.git_history,
                git_max_commits=args.git_max_commits,
                import_sarif_paths=args.import_sarif,
                exclude_tests=args.exclude_tests,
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
        elif args.format == "gitlab-sast":
            rendered = format_gitlab_sast(report)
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

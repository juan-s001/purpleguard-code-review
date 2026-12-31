"""CLI: ``python -m codereview review <path|diff> --model <name>``.

Exit codes (see standard/verdict.md): 0 approve / approve-with-comments,
10 REQUEST_CHANGES, 11 NEEDS_HUMAN, 12 INCONCLUSIVE (config error),
1 tool error (missing file, unknown model, missing credential,
provider error). Pure CLI usage errors (bad flags, missing args)
exit 2 — that is argparse's own behaviour, not a tool error.
"""

from __future__ import annotations

import argparse
import importlib.util
import json
import os
import sys
from pathlib import Path

from .config import ConfigError, get_provider, list_models, load_review_config
from .inputs import load_diff, load_target
from .providers.base import MissingCredentialError
from .providers.openai_compatible import ProviderError
from .render import render_json, render_markdown, render_sarif
from .reviewer import Reviewer, self_check_findings
from .verdict import exit_code_for

REPO_ROOT = Path(__file__).resolve().parent.parent


def _load_golden_runner():
    """Load golden/runner.py by path (it is a standalone stdlib script,
    not a package module). The CLI delegates to it; no logic is copied."""
    runner_path = REPO_ROOT / "golden" / "runner.py"
    spec = importlib.util.spec_from_file_location("golden_runner", runner_path)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"cannot load golden runner from {runner_path}")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _load_previous_findings(path: str | None) -> list:
    """Load contract findings from a previous report JSON (FR-10).

    Invalid entries are skipped with a warning, never fatal: a stale
    previous report must not break the current review.
    """
    if not path:
        return []
    from .findings import Finding
    try:
        with open(path, encoding="utf-8") as fh:
            data = json.load(fh)
    except (OSError, ValueError) as exc:
        print(f"warning: cannot read previous report {path}: {exc}", file=sys.stderr)
        return []
    findings = []
    for item in data.get("findings", []) if isinstance(data, dict) else []:
        try:
            findings.append(Finding.from_dict(item))
        except (ValueError, TypeError, AttributeError):
            continue
    return findings


def _repo_root_for(target: str) -> str:
    """Repo root for pack discovery / context gathering (LP-5, FR-3):
    the target directory itself, the parent of a target file, or the
    working directory for a diff."""
    if target == "diff" or target.startswith("diff:"):
        return os.getcwd()
    path = Path(target)
    if path.is_dir():
        return str(path)
    if path.is_file():
        return str(path.parent)
    return os.getcwd()


def _read_text_arg(path: str | None) -> str | None:
    if not path:
        return None
    with open(path, encoding="utf-8") as fh:
        return fh.read()


def _build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="codereview",
        description="purpleguard (code-review) — Deterministic AppSec + model-agnostic code review.",
    )
    sub = p.add_subparsers(dest="command", required=True)

    r = sub.add_parser("review", help="Review a file, directory, or git diff.")
    r.add_argument("target", help="File, directory, or 'diff' for git diff (unstaged). Use 'diff:<base>' for git diff <base>...HEAD.")
    r.add_argument("--model", default="ergo", help="Model name (default: ergo). See list-models.")
    r.add_argument("--format", choices=["md", "json", "sarif"], default="md", dest="fmt",
                   help="Output format: md (human), json (canonical report), sarif (code-scanning).")
    r.add_argument("--profile", help="Model profile id (muse, gemini, claude, ergo, kimi); overrides --model.")
    r.add_argument("--strictness", choices=["strict", "standard", "lenient"], default="strict",
                   help="Strictness profile (default: strict). Never switches off security / data-loss / correctness blockers.")
    r.add_argument("--review-config", help="Path to review config (.codereview/config.yml). Defaults to repo config / --config review: section.")
    r.add_argument("--self-check", action="store_true",
                   help="FR-14 author mode: debug leftovers, unrelated changes, weak description, TODOs without issue, narrating comments.")
    r.add_argument("--signals", help="Path to linter/CI/scanner JSON or SARIF to ingest (FR-4).")
    r.add_argument("--previous", help="Path to a previous report JSON (FR-10 incremental re-review): findings it marks resolved/overridden are never repeated.")
    r.add_argument("--description", help="Change description / PR text (establishes intent, FR-1).")
    r.add_argument("--out", help="Write output to this file instead of stdout.")
    r.add_argument("--mode", choices=["thorough", "two-axis"], default="thorough",
                   help="thorough (default, ranked review) or two-axis (Standards vs Spec, reported separately).")
    r.add_argument("--spec", help="Path to a spec file (two-axis mode; without it the Spec axis reports 'no spec available').")
    r.add_argument("--standards", nargs="*", default=[], help="Paths to standards docs (two-axis mode).")
    r.add_argument("--dry-run", "--prompt-only", action="store_true", dest="dry_run",
                   help="Print the exact prompt that would be sent, without calling any model (no tokens, no key needed).")
    r.add_argument("--max-tokens", type=int, default=8192, help="Max output tokens (default: 8192; Ergo floors at 8192).")
    r.add_argument("--config", help="Path to codereview.yaml (default: ./codereview.yaml if present).")
    r.add_argument(
        "--purpleguard",
        action="store_true",
        help="Run PurpleGuard deterministic security engines (SAST, Secrets, IaC) alongside code review.",
    )
    r.add_argument(
        "--purpleguard-engines",
        default=None,
        help="Comma-separated PurpleGuard engines to run with --purpleguard (default: sast,secrets,iac).",
    )

    sub.add_parser("list-models", help="List registered models and whether their API key env var is set.")
    pg = sub.add_parser(
        "security-scan",
        help="Run PurpleGuard deterministic security scan locally (no API key or LLM required).",
    )
    pg.add_argument("pg_args", nargs=argparse.REMAINDER, help="Arguments forwarded to `purpleguard scan`.")
    sb = sub.add_parser(
        "security-sbom",
        help="Generate a local CycloneDX or SPDX SBOM via PurpleGuard SCA.",
    )
    sb.add_argument("sbom_args", nargs=argparse.REMAINDER, help="Arguments forwarded to `purpleguard sbom`.")
    pt = sub.add_parser(
        "security-pentest",
        help="Run PurpleGuard assisted pentest workflow (sign-scope, plan, record, retest).",
    )
    pt.add_argument("pt_args", nargs=argparse.REMAINDER, help="Arguments forwarded to `purpleguard pentest`.")
    sub.add_parser("security-engines", help="List all seven PurpleGuard security engines and their status.")
    sc = sub.add_parser("self-check", help="FR-14 author self-review: debug leftovers, TODOs without issue, weak description.")
    sc.add_argument("targets", nargs="+", metavar="TARGET",
                    help="File(s), directory, or 'diff' / 'diff:<base>' to self-check.")
    sc.add_argument("--description", help="Change description to check for weakness.")
    g = sub.add_parser("golden", help="Golden test suite (FR-15): run or validate the 26 cases in golden/.")
    gsub = g.add_subparsers(dest="golden_command", required=True)
    gr = gsub.add_parser("run", help="Run the golden suite (mock or live).")
    gr.add_argument("--mock", action="store_true",
                    help="Use the deterministic fake reviewer (no keys, no network). Proves the harness/scoring only, not live-model quality.")
    gr.add_argument("--model", default="ergo", help="Model for live mode (default: ergo). Ignored with --mock.")
    gr.add_argument("--case", help="Run a single case, e.g. GC-01.")
    gr.add_argument("--repeat", type=int, default=3,
                    help="Repeats per case (default: 3). Blocker cases need 3/3, others 2/3.")
    gr.add_argument("--out", help="Write the JSON report to this path.")
    gr.add_argument("--live-matrix", action="store_true",
                    help="Run GC-01..GC-26 live across model families and write a dated "
                         "report to golden/reports/. Models with no key are skipped, never "
                         "faked; <3 families ran => cross-model gate NOT PROVEN, exit non-zero.")
    gr.add_argument("--models", default="ergo,claude,gemini,kimi,muse",
                    help="Comma-separated models for --live-matrix "
                         "(default: ergo,claude,gemini,kimi,muse).")
    gsub.add_parser("validate", help="Validate every golden manifest (no run).")
    return p


def _cmd_list_models() -> int:
    print(f"{'MODEL':<10} {'MODEL ID':<28} {'PROVIDER':<30} {'KEY SET'}")
    print("-" * 90)
    for e in list_models():
        print(f"{e.name:<10} {e.model:<28} {e.provider:<30} {'yes' if e.configured else 'no — set $' + e.api_key_env if e.api_key_env else 'n/a'}")
    print()
    print("Set keys in your shell / .env (never in this repo). See .env.example.")
    return 0


def _cmd_review(args: argparse.Namespace) -> int:
    try:
        files = load_target(args.target)
    except (FileNotFoundError, ValueError, RuntimeError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1

    spec_text = _read_text_arg(args.spec)
    standards_text = None
    if args.standards:
        parts = []
        for path in args.standards:
            try:
                content = _read_text_arg(path)
                if content is not None:
                    parts.append(f"--- {path} ---\n" + content)
            except OSError as exc:
                print(f"error: cannot read standards file {path}: {exc}", file=sys.stderr)
                return 1
        standards_text = "\n\n".join(parts)

    model_name = args.profile or args.model
    try:
        provider = get_provider(model_name, config_path=args.config)
    except ValueError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1

    try:
        review_cfg = load_review_config(
            config_path=args.review_config or args.config,
            repo_root=_repo_root_for(args.target),
            overrides={"strictness": args.strictness} if args.strictness else None,
        )
    except ConfigError as exc:
        # Fail closed: unreadable config -> INCONCLUSIVE (exit 12).
        print(f"error: {exc}", file=sys.stderr)
        return 12

    reviewer = Reviewer(provider, mode=args.mode, max_tokens=args.max_tokens,
                        strictness=args.strictness, config=review_cfg,
                        repo_root=_repo_root_for(args.target))
    previous_findings = _load_previous_findings(args.previous)

    if args.dry_run:
        # Show the exact prompt the review would send, including the
        # language-pack section (same discovery as Reviewer.review).
        from .packs import (
            detect_frameworks, discover_packs, pack_prompt_section,
        )
        repo_root = _repo_root_for(args.target)
        pack_set = discover_packs(
            repo_root=repo_root,
            org_path=getattr(review_cfg, "org_packs_path", "") or None)
        packs_section = pack_prompt_section(
            pack_set,
            pack_set.match_packs_for_files([f.path for f in files]),
            detect_frameworks(files, root=repo_root, pack_set=pack_set))
        system, prompt = reviewer.build_prompt_only(
            files, spec_text=spec_text, standards_text=standards_text,
            packs_section=packs_section)
        output = f"SYSTEM:\n{system}\n\nUSER:\n{prompt}\n"
        if args.out:
            with open(args.out, "w", encoding="utf-8") as fh:
                fh.write(output)
        else:
            print(output)
        return 0

    pg_engines = (
        [e.strip().lower() for e in args.purpleguard_engines.split(",") if e.strip()]
        if getattr(args, "purpleguard_engines", None)
        else None
    )
    try:
        result = reviewer.review(files, spec_text=spec_text, standards_text=standards_text,
                                 description=args.description, self_check=args.self_check,
                                 signals_path=args.signals,
                                 previous_findings=previous_findings,
                                 purpleguard=bool(getattr(args, "purpleguard", False)),
                                 purpleguard_engines=pg_engines)
    except MissingCredentialError as exc:
        # Graceful: exact env var, no traceback.
        print(f"error: {exc}", file=sys.stderr)
        return 1
    except (ProviderError, RuntimeError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    except ConfigError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 12
    except Exception as exc:
        from purpleguard.guardrails import GuardrailViolation
        if isinstance(exc, GuardrailViolation):
            print(f"guardrail error: {exc}", file=sys.stderr)
            return 2
        raise

    report = result.to_report_dict()
    if args.fmt == "json":
        output = render_json(report)
    elif args.fmt == "sarif":
        output = render_sarif(report)
    else:
        output = render_markdown(report)
    if args.out:
        with open(args.out, "w", encoding="utf-8") as fh:
            fh.write(output)
        print(f"Wrote {args.out} — verdict: {result.verdict_code} ({len(result.contract_findings)} findings)")
    else:
        print(output)
    # Exit codes: 0 APPROVE/APPROVE_WITH_COMMENTS, 10 REQUEST_CHANGES,
    # 11 NEEDS_HUMAN, 12 INCONCLUSIVE, 1 tool error.
    return exit_code_for(result.verdict_code or "APPROVE")


def _cmd_self_check(args: argparse.Namespace) -> int:
    files = []
    seen_paths: set[str] = set()
    try:
        for target in args.targets:
            for cf in load_target(target):
                if cf.path not in seen_paths:
                    seen_paths.add(cf.path)
                    files.append(cf)
    except (FileNotFoundError, ValueError, RuntimeError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    findings = self_check_findings(files, args.description)
    if not findings:
        print("Self-check clean: no debug leftovers, TODOs without issue, or weak description found.")
        return 0
    for f in findings:
        loc = f.location[0] if f.location else {}
        print(f"- [{f.severity}] {f.dimension} {loc.get('file', '')}:{loc.get('start') or ''} — {f.explanation}")
        print(f"  Suggestion: {f.suggestion}")
    return 0


def _cmd_golden(args: argparse.Namespace) -> int:
    """Delegate to golden/runner.py (imported by path; no logic copied).

    ``golden run`` returns 0 when every selected case passes, 1 when
    at least one fails, 2 on validation / live-mode failure.
    """
    runner = _load_golden_runner()
    if args.golden_command == "validate":
        return runner.main(["validate"])
    argv = ["run"]
    if args.live_matrix:
        argv.append("--live-matrix")
    if args.mock:
        argv.append("--mock")
    argv += ["--model", args.model]
    argv += ["--models", args.models]
    if args.case:
        argv += ["--case", args.case]
    argv += ["--repeat", str(args.repeat)]
    if args.out:
        argv += ["--out", args.out]
    return runner.main(argv)


def main(argv: list[str] | None = None) -> int:
    parser = _build_parser()
    args = parser.parse_args(argv)
    if args.command == "list-models":
        return _cmd_list_models()
    if args.command == "security-scan":
        from purpleguard.cli import main as pg_main
        return pg_main(["scan", *args.pg_args])
    if args.command == "security-sbom":
        from purpleguard.cli import main as pg_main
        return pg_main(["sbom", *args.sbom_args])
    if args.command == "security-pentest":
        from purpleguard.cli import main as pg_main
        return pg_main(["pentest", *args.pt_args])
    if args.command == "security-engines":
        from purpleguard.cli import main as pg_main
        return pg_main(["engines"])
    if args.command == "self-check":
        return _cmd_self_check(args)
    if args.command == "golden":
        return _cmd_golden(args)
    return _cmd_review(args)


if __name__ == "__main__":
    raise SystemExit(main())

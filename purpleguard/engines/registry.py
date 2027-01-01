"""Engine registry and scan orchestrator."""

from __future__ import annotations

from dataclasses import dataclass, field
import os
from pathlib import Path

from purpleguard.config import PurpleGuardConfig, apply_rule_config, load_config
from purpleguard.correlation import correlate_findings, rank_findings
from purpleguard.discovery import discover_diff_files, discover_files
from purpleguard.engines.dast import DASTEngine
from purpleguard.engines.iac import IaCEngine
from purpleguard.engines.iast import IASTEngine
from purpleguard.engines.pentest import PentestEngine
from purpleguard.engines.sast import SASTEngine
from purpleguard.engines.sca import SCAEngine
from purpleguard.engines.secrets import SecretsEngine
from purpleguard.guardrails import GuardrailViolation
from purpleguard.models import EngineResult, Finding, ScanContext, SecurityEngine
from purpleguard.sarif_import import import_sarif_findings

ALL_ENGINES: tuple[type[SecurityEngine], ...] = (
    SASTEngine,
    SecretsEngine,
    IaCEngine,
    SCAEngine,
    DASTEngine,
    IASTEngine,
    PentestEngine,
)

DEFAULT_STATIC_ENGINES: tuple[str, ...] = ("sast", "secrets", "iac", "sca")


def get_all_engines() -> list[SecurityEngine]:
    return [cls() for cls in ALL_ENGINES]


def get_engine_map() -> dict[str, SecurityEngine]:
    return {eng.engine_id: eng for eng in get_all_engines()}


@dataclass
class ScanReport:
    target: str
    engines_executed: list[str]
    engine_results: list[EngineResult]
    findings: list[Finding]
    errors: list[str] = field(default_factory=list)
    config: PurpleGuardConfig = field(default_factory=PurpleGuardConfig)


def run_scan(
    target: Path,
    selected_engines: list[str] | None = None,
    exclude_engines: list[str] | None = None,
    dast_target_url: str | None = None,
    dast_allow_remote: bool = False,
    dast_max_requests: int = 40,
    iast_enabled: bool = False,
    iast_observations_path: Path | None = None,
    pentest_scope_path: Path | None = None,
    pentest_key_hex: str | None = None,
    pentest_ledger_path: Path | None = None,
    config_path: Path | None = None,
    diff_base: str | None = None,
    sca_advisory_db: Path | None = None,
    scan_git_history: bool | None = None,
    git_max_commits: int | None = None,
    import_sarif_paths: list[Path] | None = None,
    env: dict[str, str] | None = None,
    exclude_tests: bool = False,
) -> ScanReport:
    """Orchestrate selected engines, normalize, correlate, apply config, and rank findings."""
    engine_map = get_engine_map()
    if selected_engines is None:
        chosen = list(DEFAULT_STATIC_ENGINES)
    else:
        unknown = [e for e in selected_engines if e not in engine_map]
        if unknown:
            raise GuardrailViolation(f"Unknown engine(s): {', '.join(unknown)}")
        chosen = list(selected_engines)

    if exclude_engines:
        excluded = set(exclude_engines)
        chosen = [e for e in chosen if e not in excluded]

    cfg = load_config(target, config_path=config_path)
    if diff_base:
        files = discover_diff_files(target, diff_base)
        if exclude_tests:
            from purpleguard.discovery import is_test_path

            root_res = target.resolve()
            files = [
                f for f in files
                if not is_test_path(f.resolve().relative_to(root_res).as_posix())
            ]
    else:
        files = discover_files(target, exclude_tests=exclude_tests)
    context = ScanContext(
        target=target,
        files=files,
        dast_target_url=dast_target_url,
        dast_allow_remote=dast_allow_remote,
        dast_max_requests=dast_max_requests,
        iast_enabled=iast_enabled,
        iast_observations_path=iast_observations_path,
        pentest_scope_path=pentest_scope_path,
        pentest_public_key_hex=pentest_key_hex or (env or os.environ).get("PURPLEGUARD_SCOPE_KEY"),
        pentest_ledger_path=pentest_ledger_path,
        sca_advisory_db=sca_advisory_db or cfg.sca.advisory_db,
        taint_enabled=cfg.sast.taint_enabled,
        taint_max_call_depth=cfg.sast.taint_max_call_depth,
        taint_max_nodes=cfg.sast.taint_max_nodes,
        extra_sql_sinks=set(cfg.sast.extra_sql_sinks),
        extra_path_sanitizers=set(cfg.sast.extra_path_sanitizers),
        custom_sast_rules=list(cfg.sast.custom_rules),
        custom_secret_rules=list(cfg.secrets.custom_rules),
        scan_git_history=(
            scan_git_history if scan_git_history is not None else cfg.secrets.scan_git_history
        ),
        git_max_commits=(
            git_max_commits if git_max_commits is not None else cfg.secrets.git_max_commits
        ),
        env=dict(env) if env is not None else dict(os.environ),
    )

    engine_results: list[EngineResult] = []
    raw_findings: list[Finding] = []
    errors: list[str] = []

    for engine_id in chosen:
        engine = engine_map[engine_id]
        try:
            res = engine.run(context)
        except GuardrailViolation:
            raise
        except Exception as exc:  # noqa: BLE001
            errors.append(f"Engine '{engine_id}' failed: {exc}")
            engine_results.append(
                EngineResult(
                    engine_id=engine_id,
                    status=engine.status,
                    findings=[],
                    errors=[str(exc)],
                )
            )
            continue

        engine_results.append(res)
        raw_findings.extend(res.findings)
        errors.extend(res.errors)

    for sarif_path in import_sarif_paths or []:
        raw_findings.extend(import_sarif_findings(sarif_path))

    correlated = correlate_findings(raw_findings)
    configured = rank_findings(apply_rule_config(correlated, cfg))
    return ScanReport(
        target=str(target),
        engines_executed=chosen,
        engine_results=engine_results,
        findings=configured,
        errors=errors,
        config=cfg,
    )

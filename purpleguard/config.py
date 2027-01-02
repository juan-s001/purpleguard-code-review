"""Configuration loader for purpleguard.toml (zero external dependencies)."""

from __future__ import annotations

from dataclasses import dataclass, field
import fnmatch
from pathlib import Path
from typing import Any

try:
    import tomllib  # Python 3.11+
except ModuleNotFoundError:  # pragma: no cover
    tomllib = None  # type: ignore[assignment]

from purpleguard.guardrails import GuardrailViolation
from purpleguard.models import Finding, Severity


@dataclass(frozen=True)
class CustomSASTRule:
    rule_id: str
    title: str
    cwe: str
    severity: Severity
    pattern: str
    languages: tuple[str, ...] = ()
    exclude_pattern: str | None = None
    summary: str = ""
    remediation: str = ""
    confidence: float = 0.85


@dataclass(frozen=True)
class CustomSecretRule:
    rule_id: str
    title: str
    pattern: str
    severity: Severity = Severity.HIGH
    min_entropy: float = 0.0
    confidence: float = 0.90


@dataclass
class SASTConfig:
    disable: set[str] = field(default_factory=set)
    enable: set[str] = field(default_factory=set)
    severity_overrides: dict[str, Severity] = field(default_factory=dict)
    per_file_ignores: dict[str, set[str]] = field(default_factory=dict)
    extra_sql_sinks: set[str] = field(default_factory=set)
    extra_path_sanitizers: set[str] = field(default_factory=set)
    custom_rules: list[CustomSASTRule] = field(default_factory=list)
    taint_enabled: bool = True
    taint_max_call_depth: int = 4
    taint_max_nodes: int = 5000


@dataclass
class SecretsConfig:
    custom_rules: list[CustomSecretRule] = field(default_factory=list)
    scan_git_history: bool = False
    git_max_commits: int = 100


@dataclass
class SCAConfig:
    advisory_db: Path | None = None
    offline_only: bool = True


@dataclass
class PurpleGuardConfig:
    sast: SASTConfig = field(default_factory=SASTConfig)
    secrets: SecretsConfig = field(default_factory=SecretsConfig)
    sca: SCAConfig = field(default_factory=SCAConfig)
    fail_on: Severity | None = None
    min_risk_score: float | None = None
    source_path: Path | None = None


def _parse_toml(path: Path) -> dict[str, Any]:
    if tomllib is None:
        raise GuardrailViolation(
            f"Cannot parse {path}: tomllib requires Python 3.11+."
        )
    try:
        return tomllib.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        raise GuardrailViolation(f"Invalid purpleguard config {path}: {exc}") from exc


def load_config(
    target: Path,
    config_path: Path | None = None,
) -> PurpleGuardConfig:
    """Load purpleguard.toml from explicit path or target root if present."""
    candidate = config_path
    if candidate is None:
        root = target.parent if target.is_file() else target
        default_path = root / "purpleguard.toml"
        if default_path.is_file():
            candidate = default_path

    if candidate is None:
        return PurpleGuardConfig()

    if not candidate.is_file():
        raise GuardrailViolation(f"Config file not found: {candidate}")

    raw = _parse_toml(candidate)
    cfg = PurpleGuardConfig(source_path=candidate)

    sast_raw = raw.get("sast", {})
    if isinstance(sast_raw, dict):
        cfg.sast.disable = {str(r).strip() for r in sast_raw.get("disable", []) if str(r).strip()}
        cfg.sast.enable = {str(r).strip() for r in sast_raw.get("enable", []) if str(r).strip()}

        sev_raw = sast_raw.get("severity_overrides", {})
        if isinstance(sev_raw, dict):
            for rule_id, sev_val in sev_raw.items():
                try:
                    cfg.sast.severity_overrides[str(rule_id)] = Severity.from_str(str(sev_val))
                except ValueError as exc:
                    raise GuardrailViolation(
                        f"Invalid severity override for {rule_id!r}: {sev_val!r}"
                    ) from exc

        pfi_raw = sast_raw.get("per_file_ignores", {})
        if isinstance(pfi_raw, dict):
            for glob_pat, rules in pfi_raw.items():
                if isinstance(rules, list):
                    cfg.sast.per_file_ignores[str(glob_pat)] = {str(r).strip() for r in rules}

        custom_raw = sast_raw.get("custom", {})
        if isinstance(custom_raw, dict):
            cfg.sast.extra_sql_sinks = {
                str(s).strip() for s in custom_raw.get("extra_sql_sinks", []) if str(s).strip()
            }
            cfg.sast.extra_path_sanitizers = {
                str(s).strip()
                for s in custom_raw.get("extra_path_sanitizers", [])
                if str(s).strip()
            }

        taint_raw = sast_raw.get("taint", {})
        if isinstance(taint_raw, dict):
            if "enabled" in taint_raw:
                cfg.sast.taint_enabled = bool(taint_raw["enabled"])
            if "max_call_depth" in taint_raw:
                cfg.sast.taint_max_call_depth = max(1, int(taint_raw["max_call_depth"]))
            if "max_nodes" in taint_raw:
                cfg.sast.taint_max_nodes = max(100, int(taint_raw["max_nodes"]))

        for item in sast_raw.get("custom_rules", []) or []:
            if not isinstance(item, dict) or not item.get("id") or not item.get("pattern"):
                continue
            try:
                sev = Severity.from_str(str(item.get("severity", "high")))
            except ValueError as exc:
                raise GuardrailViolation(f"Invalid custom SAST rule severity: {item.get('severity')!r}") from exc
            langs = tuple(str(x).strip().lower().lstrip(".") for x in item.get("languages", []))
            cfg.sast.custom_rules.append(
                CustomSASTRule(
                    rule_id=str(item["id"]).strip(),
                    title=str(item.get("title") or item["id"]),
                    cwe=str(item.get("cwe", "CWE-20")),
                    severity=sev,
                    pattern=str(item["pattern"]),
                    languages=langs,
                    exclude_pattern=str(item["exclude_pattern"]) if item.get("exclude_pattern") else None,
                    summary=str(item.get("summary") or f"Matched custom SAST rule {item['id']}."),
                    remediation=str(item.get("remediation") or "Review and remediate per project security policy."),
                    confidence=float(item.get("confidence", 0.85)),
                )
            )

    sec_raw = raw.get("secrets", {})
    if isinstance(sec_raw, dict):
        if "scan_git_history" in sec_raw:
            cfg.secrets.scan_git_history = bool(sec_raw["scan_git_history"])
        if "git_max_commits" in sec_raw:
            cfg.secrets.git_max_commits = max(1, int(sec_raw["git_max_commits"]))
        for item in sec_raw.get("custom_rules", []) or []:
            if not isinstance(item, dict) or not item.get("id") or not item.get("pattern"):
                continue
            try:
                sev = Severity.from_str(str(item.get("severity", "high")))
            except ValueError as exc:
                raise GuardrailViolation(f"Invalid custom secret rule severity: {item.get('severity')!r}") from exc
            cfg.secrets.custom_rules.append(
                CustomSecretRule(
                    rule_id=str(item["id"]).strip(),
                    title=str(item.get("title") or item["id"]),
                    pattern=str(item["pattern"]),
                    severity=sev,
                    min_entropy=float(item.get("min_entropy", 0.0)),
                    confidence=float(item.get("confidence", 0.90)),
                )
            )

    sca_raw = raw.get("sca", {})
    if isinstance(sca_raw, dict):
        if sca_raw.get("advisory_db"):
            db_path = Path(str(sca_raw["advisory_db"]))
            if not db_path.is_absolute():
                db_path = (candidate.parent / db_path).resolve()
            cfg.sca.advisory_db = db_path
        if "offline_only" in sca_raw:
            cfg.sca.offline_only = bool(sca_raw["offline_only"])

    gate_raw = raw.get("gate", {})
    if isinstance(gate_raw, dict):
        if gate_raw.get("fail_on"):
            try:
                cfg.fail_on = Severity.from_str(str(gate_raw["fail_on"]))
            except ValueError as exc:
                raise GuardrailViolation(
                    f"Invalid gate.fail_on value: {gate_raw['fail_on']!r}"
                ) from exc
        if gate_raw.get("min_risk_score") is not None:
            cfg.min_risk_score = float(gate_raw["min_risk_score"])

    return cfg


def apply_rule_config(findings: list[Finding], config: PurpleGuardConfig) -> list[Finding]:
    """Filter and adjust findings according to purpleguard.toml rule settings."""
    sast_cfg = config.sast
    kept: list[Finding] = []

    for finding in findings:
        rule_id = finding.rule_id
        # Explicit disable list
        if rule_id in sast_cfg.disable:
            continue
        # If explicit enable list is set for SAST rules, enforce it
        if sast_cfg.enable and rule_id.startswith("sast.") and rule_id not in sast_cfg.enable:
            continue

        # Per-file glob ignores
        rel_path = (finding.location.path or "").replace("\\", "/")
        ignored_by_glob = False
        for pattern, ignored_rules in sast_cfg.per_file_ignores.items():
            if rel_path and (
                fnmatch.fnmatch(rel_path, pattern)
                or fnmatch.fnmatch(Path(rel_path).name, pattern)
            ):
                if "*" in ignored_rules or rule_id in ignored_rules:
                    ignored_by_glob = True
                    break
        if ignored_by_glob:
            continue

        # Severity overrides (copy to avoid mutating caller-owned Finding objects)
        if rule_id in sast_cfg.severity_overrides:
            from copy import deepcopy

            finding = deepcopy(finding)
            finding.severity = sast_cfg.severity_overrides[rule_id]

        kept.append(finding)

    return kept

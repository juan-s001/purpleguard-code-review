"""Model registry: name -> provider. Loaded from config + env, no keys needed to list.

Sources, in precedence order (later wins for model id / base URL):
1. Built-in defaults below (5 models + generic).
2. ``codereview.yaml`` in the current directory, or the path in
   ``CODEREVIEW_CONFIG`` — adds models or overrides a default's model
   id / base URL. Only ``provider: openai-compatible`` entries are
   supported from YAML (keeps config-only adds to <10 lines, no code).
3. Env vars (``*_MODEL``, ``*_BASE_URL``) — read by each provider.

``list_models()`` never touches credentials, so it works with no keys
set. ``get_provider(name)`` builds the adapter and raises a clear
error for an unknown name; the missing-key error only surfaces when
the provider is actually *used*.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
from dataclasses import dataclass, field
from datetime import date

from .providers.base import MissingCredentialError
from .providers.claude import ClaudeProvider
from .providers.ergo import ErgoProvider
from .providers.gemini import GeminiProvider
from .providers.openai_compatible import (
    OpenAICompatibleProvider,
    generic_provider,
    kimi_provider,
    muse_provider,
)

DEFAULT_CONFIG_PATHS = ("codereview.yaml", "codereview.yml")


@dataclass
class ModelEntry:
    """One row in the registry."""

    name: str
    provider: str  # human provider name
    model: str
    api_key_env: str  # "" if no key needed
    description: str = ""
    configured: bool = field(default=False, init=False)

    def refresh_configured(self) -> "ModelEntry":
        self.configured = bool(self.api_key_env) and bool(os.environ.get(self.api_key_env))
        # Ergo also works with AWS profile / SSO creds, not just the bearer key.
        if self.name == "ergo" and (
            os.environ.get("AWS_ACCESS_KEY_ID") or os.environ.get("AWS_PROFILE")
        ):
            self.configured = True
        return self


def _yaml_models(path: str) -> list[dict]:
    """Minimal YAML reader for the flat `models:` list — stdlib only.

    Supports only the shape documented in codereview.yaml (name,
    provider, model, base_url, api_key_env). Returns [] if the file
    is absent; raises ValueError on a malformed entry. Full YAML
    (nested maps, anchors) is intentionally out of scope — keep the
    file flat and it parses.
    """
    if not os.path.exists(path):
        return []
    entries: list[dict] = []
    current: dict | None = None
    in_models = False
    with open(path, encoding="utf-8") as fh:
        for raw in fh:
            line = raw.rstrip("\n")
            if not line.strip() or line.lstrip().startswith("#"):
                continue
            if line.startswith("models:"):
                in_models = True
                continue
            if not in_models:
                continue
            stripped = line.strip()
            if stripped.startswith("- "):
                if current is not None:
                    entries.append(current)
                current = {}
                stripped = stripped[2:].strip()
                if not stripped:
                    continue
            if current is None:
                continue
            if ":" in stripped:
                key, _, value = stripped.partition(":")
                current[key.strip()] = value.strip().strip('"').strip("'")
    if current is not None:
        entries.append(current)
    return entries


def _builtin_entries() -> dict[str, ModelEntry]:
    return {
        "muse": ModelEntry(
            name="muse", provider="Muse", model="muse-spark",
            api_key_env="MUSE_API_KEY",
            description="Muse Spark, OpenAI-compatible. Set MUSE_BASE_URL for your endpoint.",
        ),
        "gemini": ModelEntry(
            name="gemini", provider="Google Gemini", model="gemini-2.5-pro",
            api_key_env="GEMINI_API_KEY",
            description="Gemini 2.5 Pro via Google GenAI REST.",
        ),
        "claude": ModelEntry(
            name="claude", provider="Anthropic Claude", model="claude-sonnet-4-5",
            api_key_env="ANTHROPIC_API_KEY",
            description="Claude Sonnet 4.5 (default). Set ANTHROPIC_MODEL=claude-opus-4-5 for max strength.",
        ),
        "ergo": ModelEntry(
            name="ergo", provider="Amazon Ergo (Bedrock)", model="global.amazon.ergo-1.0",
            api_key_env="AWS_BEARER_TOKEN_BEDROCK",
            description="Ergo 1.0 on Bedrock, us-west-2. $1/$3 per M tokens. Needs boto3.",
        ),
        "kimi": ModelEntry(
            name="kimi", provider="Kimi (Moonshot)", model="kimi-k2",
            api_key_env="MOONSHOT_API_KEY",
            description="Kimi K2 via Moonshot OpenAI-compatible API.",
        ),
        "generic": ModelEntry(
            name="generic", provider="OpenAI-compatible (generic)", model="gpt-4o",
            api_key_env="OPENAI_COMPATIBLE_API_KEY",
            description="Any OpenAI-compatible model via OPENAI_COMPATIBLE_* env vars.",
        ),
    }


def _apply_yaml(entries: dict[str, ModelEntry], config_path: str | None) -> None:
    path = config_path or os.environ.get("CODEREVIEW_CONFIG") or ""
    if not path:
        for candidate in DEFAULT_CONFIG_PATHS:
            if os.path.exists(candidate):
                path = candidate
                break
    if not path:
        return
    for item in _yaml_models(path):
        name = item.get("name", "")
        provider_kind = item.get("provider", "openai-compatible")
        if not name:
            raise ValueError(f"{path}: model entry missing 'name': {item}")
        if provider_kind != "openai-compatible":
            raise ValueError(
                f"{path}: model '{name}': only provider 'openai-compatible' "
                "is supported from config; built-in providers need code."
            )
        entries[name] = ModelEntry(
            name=name,
            provider=item.get("provider_name", "OpenAI-compatible (config)"),
            model=item.get("model", ""),
            api_key_env=item.get("api_key_env", "OPENAI_COMPATIBLE_API_KEY"),
            description=item.get("description", f"Config-added model '{name}'."),
        )
        # stash extra fields on the entry for get_provider()
        entries[name].__dict__["_base_url"] = item.get("base_url", "")
        entries[name].__dict__["_config_provider"] = provider_kind


def list_models(config_path: str | None = None) -> list[ModelEntry]:
    """All registered models. Works with no API keys set."""
    entries = _builtin_entries()
    _apply_yaml(entries, config_path)
    # Env overrides for the default model ids, so `list-models` shows truth.
    env_model = {
        "muse": "MUSE_MODEL", "gemini": "GEMINI_MODEL", "claude": "ANTHROPIC_MODEL",
        "ergo": "ERGO_MODEL", "kimi": "MOONSHOT_MODEL", "generic": "OPENAI_COMPATIBLE_MODEL",
    }
    for name, var in env_model.items():
        if name in entries and os.environ.get(var):
            entries[name].model = os.environ[var]
    return [e.refresh_configured() for e in entries.values()]


def get_provider(name: str, config_path: str | None = None):
    """Build the adapter for ``name``. Unknown name -> ValueError with the valid list."""
    entries = {e.name: e for e in list_models(config_path)}
    if name not in entries:
        valid = ", ".join(sorted(entries))
        raise ValueError(f"Unknown model '{name}'. Available: {valid}")
    entry = entries[name]
    if name == "muse":
        return muse_provider(model=entry.model)
    if name == "gemini":
        return GeminiProvider(model=entry.model)
    if name == "claude":
        return ClaudeProvider(model=entry.model)
    if name == "ergo":
        return ErgoProvider(model=entry.model)
    if name == "kimi":
        return kimi_provider(model=entry.model)
    if name == "generic":
        return generic_provider(model=entry.model)
    # Config-added openai-compatible model.
    base_url = entry.__dict__.get("_base_url") or os.environ.get("OPENAI_COMPATIBLE_BASE_URL", "")
    if not base_url:
        raise MissingCredentialError(
            entry.provider, [entry.api_key_env, "OPENAI_COMPATIBLE_BASE_URL"]
        )
    return OpenAICompatibleProvider(
        name=entry.name, provider_name=entry.provider, model=entry.model,
        base_url=base_url, api_key_env=entry.api_key_env,
    )


# ---------------------------------------------------------------------------
# Review configuration (IR-C1..C4, LP-2, P4) — layered, fail-closed.
# Layers, later overriding earlier: builtin < org < repo
# (.codereview/config.yml) < invocation flags. The repo config may also
# live in the ``review:`` section of codereview.yaml (the --config file).
# ---------------------------------------------------------------------------

DEFAULT_EXCLUDES = [
    "vendor/**", "**/vendor/**", "**/*.generated.*", ".env*", "**/.env*",
    "**/node_modules/**", "**/__pycache__/**", "*.min.js", "**/*.min.js",
    "**/dist/**", "**/build/**",
]
PROTECTED_SUPPRESSION_TOKENS = (
    "security", "authz", "authn", "secret", "crypto", "data-loss",
    "dataloss", "correctness", "injection", "sqli", "xss", "ssrf",
)
STRICTNESSES = ("strict", "standard", "lenient")


class ConfigError(ValueError):
    """Raised when review configuration is unreadable or invalid.

    Callers fail closed to INCONCLUSIVE on this (never approve).
    """


def _scalar(value: str):
    value = value.strip()
    if value in ('""', "''"):
        return ""
    if value.startswith("[") and value.endswith("]"):
        inner = value[1:-1].strip()
        if not inner:
            return []
        return [_scalar(part) for part in inner.split(",")]
    if len(value) >= 2 and value[0] == value[-1] and value[0] in "\"'":
        return value[1:-1]
    if value.lower() in ("true", "yes"):
        return True
    if value.lower() in ("false", "no"):
        return False
    if value.lower() in ("null", "~"):
        return None
    try:
        return int(value)
    except ValueError:
        pass
    try:
        return float(value)
    except ValueError:
        pass
    return value


def _mini_yaml_load(text: str):
    """Minimal YAML subset parser (stdlib only, PyYAML optional).

    Supports nested mappings by indentation, lists of scalars and
    mappings (``- key: value``), inline lists, quoted strings, and
    ints/bools. Raises ConfigError on malformed input. If PyYAML is
    installed, prefer it.
    """
    try:
        import yaml  # type: ignore
        return yaml.safe_load(text) or {}
    except ImportError:
        pass
    except Exception as exc:  # PyYAML present but file invalid
        raise ConfigError(f"invalid YAML: {exc}") from exc
    lines = [ln.rstrip() for ln in text.splitlines()
             if ln.strip() and not ln.lstrip().startswith("#")]
    if not lines:
        return {}
    return _parse_yaml_with_lists(lines)


def _parse_yaml_with_lists(lines: list[str]):
    """Indent parser that correctly handles mapping/list nesting."""
    def parse_block(idx: int, indent: int):
        # Returns (value, next_idx). Value is dict or list.
        items: list = []
        mapping: dict = {}
        is_list = False
        i = idx
        while i < len(lines):
            raw = lines[i]
            ind = len(raw) - len(raw.lstrip())
            if ind < indent:
                break
            content = raw.strip()
            if ind > indent:
                break
            if content.startswith("- "):
                is_list = True
                item_text = content[2:].strip()
                if ":" in item_text and not item_text.startswith(('"', "'")):
                    key, _, val = item_text.partition(":")
                    entry: dict = {}
                    nxt = i + 1
                    if val.strip():
                        entry[key.strip()] = _scalar(val)
                    else:
                        # Nested mapping under this key: parse following lines at deeper indent
                        sub, nxt = parse_block(i + 1, ind + 2)
                        entry[key.strip()] = sub
                    # Remaining keys of this list item are at same indent+2
                    j = nxt
                    while j < len(lines):
                        r2 = lines[j]
                        ind2 = len(r2) - len(r2.lstrip())
                        if ind2 != ind + 2 or r2.strip().startswith("- "):
                            break
                        k2, _, v2 = r2.strip().partition(":")
                        if v2.strip():
                            entry[k2.strip()] = _scalar(v2)
                        else:
                            sub2, nxt2 = parse_block(j + 1, ind2 + 2)
                            entry[k2.strip()] = sub2
                            j = nxt2
                            continue
                        j += 1
                    items.append(entry)
                    i = j
                    continue
                items.append(_scalar(item_text))
                i += 1
                continue
            if ":" not in content:
                raise ConfigError(f"invalid YAML line (expected key: value): {raw!r}")
            key, _, val = content.partition(":")
            key = key.strip()
            val = val.strip()
            if val:
                mapping[key] = _scalar(val)
                i += 1
            else:
                # Look ahead: list or mapping?
                nxt = i + 1
                if nxt < len(lines) and (len(lines[nxt]) - len(lines[nxt].lstrip())) > ind:
                    sub, nxt2 = parse_block(nxt, len(lines[nxt]) - len(lines[nxt].lstrip()))
                    mapping[key] = sub
                    i = nxt2
                else:
                    mapping[key] = {}
                    i += 1
        return (items if is_list else mapping), i
    value, next_idx = parse_block(0, 0)
    if next_idx < len(lines):
        raise ConfigError(f"invalid YAML indentation: {lines[next_idx]!r}")
    if not isinstance(value, dict):
        raise ConfigError("top-level YAML config must be a mapping")
    return value


def _load_yaml_file(path: str) -> dict:
    try:
        with open(path, encoding="utf-8") as fh:
            text = fh.read()
    except OSError as exc:
        raise ConfigError(f"cannot read config {path}: {exc}") from exc
    try:
        data = _mini_yaml_load(text)
    except ConfigError:
        raise
    except Exception as exc:
        raise ConfigError(f"invalid YAML in {path}: {exc}") from exc
    if data is None:
        return {}
    if not isinstance(data, dict):
        raise ConfigError(f"{path}: top level must be a mapping")
    return data


def _validate_suppressions(suppressions: list, source: str) -> list[dict]:
    out: list[dict] = []
    for entry in suppressions or []:
        if not isinstance(entry, dict):
            raise ConfigError(f"{source}: suppression must be a mapping: {entry!r}")
        rule = str(entry.get("rule", "")).strip()
        reason = str(entry.get("reason", "")).strip()
        expires = str(entry.get("expires", "")).strip()
        if not rule:
            raise ConfigError(f"{source}: suppression missing 'rule': {entry!r}")
        if not reason:
            raise ConfigError(f"{source}: suppression of {rule} requires a 'reason'")
        if not expires:
            raise ConfigError(f"{source}: suppression of {rule} requires an 'expires' date")
        try:
            date.fromisoformat(expires)
        except ValueError as exc:
            raise ConfigError(f"{source}: suppression of {rule} has invalid expires date {expires!r} (use YYYY-MM-DD)") from exc
        lowered = rule.lower()
        if any(tok in lowered for tok in PROTECTED_SUPPRESSION_TOKENS):
            raise ConfigError(
                f"{source}: suppression of {rule} rejected — security / data-loss / "
                "correctness suppressions are not allowed (IR-C3, LP-2)"
            )
        out.append({"rule": rule, "reason": reason, "expires": expires})
    return out


@dataclass
class ReviewConfig:
    """Layered review configuration (IR-C1)."""
    strictness: str = "strict"
    profile: str = "strict"
    max_chunk_lines: int = 400
    max_nits: int = 5
    min_coverage: float = 0.7
    excludes: list[str] = field(default_factory=lambda: list(DEFAULT_EXCLUDES))
    escalate_add: list[str] = field(default_factory=list)
    suppressions: list[dict] = field(default_factory=list)
    languages: str = "auto"
    org_packs_path: str = ""  # LP-5: config-declared org pack layer
    sources: list[str] = field(default_factory=list)
    project_standards: dict = field(default_factory=dict)
    config_hash: str = ""

    def canonical(self) -> dict:
        return {
            "strictness": self.strictness, "profile": self.profile,
            "max_chunk_lines": self.max_chunk_lines, "max_nits": self.max_nits,
            "min_coverage": self.min_coverage, "excludes": sorted(self.excludes),
            "escalate_add": sorted(self.escalate_add),
            "suppressions": self.suppressions, "languages": self.languages,
            "org_packs_path": self.org_packs_path,
        }

    def compute_hash(self) -> str:
        return hashlib.sha256(
            json.dumps(self.canonical(), sort_keys=True).encode("utf-8")
        ).hexdigest()


def _apply_review_dict(cfg: ReviewConfig, data: dict, source: str) -> None:
    if not isinstance(data, dict):
        raise ConfigError(f"{source}: review config must be a mapping")
    strictness = data.get("strictness") or data.get("profile")
    if strictness is not None:
        if str(strictness) not in STRICTNESSES:
            raise ConfigError(f"{source}: strictness must be one of {STRICTNESSES}")
        cfg.strictness = str(strictness)
        cfg.profile = str(strictness)
    size = data.get("size") or {}
    if isinstance(size, dict):
        if "max_chunk_lines" in size:
            cfg.max_chunk_lines = int(size["max_chunk_lines"])
        if "max_nits" in size:
            cfg.max_nits = int(size["max_nits"])
    nits = data.get("nits") or {}
    if isinstance(nits, dict) and "max" in nits:
        cfg.max_nits = int(nits["max"])
    if "max_chunk_lines" in data:
        cfg.max_chunk_lines = int(data["max_chunk_lines"])
    if "max_nits" in data:
        cfg.max_nits = int(data["max_nits"])
    if "min_coverage" in data:
        cfg.min_coverage = float(data["min_coverage"])
    paths = data.get("paths") or {}
    if isinstance(paths, dict) and paths.get("exclude"):
        cfg.excludes = list(paths["exclude"])
    if data.get("exclude"):
        cfg.excludes = list(data["exclude"])
    esc = data.get("escalate") or {}
    if isinstance(esc, dict) and esc.get("add"):
        cfg.escalate_add = list(esc["add"])
    if data.get("languages"):
        cfg.languages = str(data["languages"])
    if data.get("org_packs_path"):
        cfg.org_packs_path = str(data["org_packs_path"])
    packs_cfg = data.get("packs") or {}
    if isinstance(packs_cfg, dict) and packs_cfg.get("org_path"):
        cfg.org_packs_path = str(packs_cfg["org_path"])
    if "suppress" in data:
        cfg.suppressions = _validate_suppressions(data["suppress"], source)
    if cfg.max_chunk_lines < 50 or cfg.max_chunk_lines > 2000:
        raise ConfigError(f"{source}: max_chunk_lines out of range (50-2000): {cfg.max_chunk_lines}")
    if cfg.max_nits < 0 or cfg.max_nits > 20:
        raise ConfigError(f"{source}: max_nits out of range (0-20): {cfg.max_nits}")


def read_project_standards(root: str) -> dict:
    """Read CONTRIBUTING / STYLE / CODEOWNERS / ADRs when present (IR-C2).

    Project standards win over generic ones on style (P4). Returns
    {path: text} (truncated to 8k chars each); missing files are absent.
    """
    standards: dict[str, str] = {}
    if not root or not os.path.isdir(root):
        return standards
    candidates = [
        "CONTRIBUTING.md", ".github/CONTRIBUTING.md", "STYLE.md", "STYLEGUIDE.md",
        "CODEOWNERS", ".github/CODEOWNERS", "docs/STYLE.md", "ARCHITECTURE.md",
    ]
    for rel in candidates:
        path = os.path.join(root, rel)
        if os.path.isfile(path):
            try:
                with open(path, encoding="utf-8", errors="replace") as fh:
                    standards[rel] = fh.read()[:8000]
            except OSError:
                continue
    adr_dir = os.path.join(root, "docs", "adr")
    if os.path.isdir(adr_dir):
        for name in sorted(os.listdir(adr_dir))[:10]:
            if name.endswith(".md"):
                try:
                    with open(os.path.join(adr_dir, name), encoding="utf-8", errors="replace") as fh:
                        standards[f"docs/adr/{name}"] = fh.read()[:8000]
                except OSError:
                    continue
    return standards


def is_excluded(path: str, excludes: list[str]) -> bool:
    """Glob-ish match for path exclusions (IR-C4). Supports **, *, trailing /**."""
    import fnmatch
    normalized = path.replace(os.sep, "/")
    for pattern in excludes:
        pat = pattern.replace(os.sep, "/")
        if fnmatch.fnmatch(normalized, pat):
            return True
        if pat.endswith("/**") and normalized.startswith(pat[:-3]):
            return True
        if pat.startswith("**/") and fnmatch.fnmatch(normalized, pat[3:]):
            return True
        base = normalized.rsplit("/", 1)[-1]
        if fnmatch.fnmatch(base, pat):
            return True
    return False


def load_review_config(
    repo_root: str | None = None,
    config_path: str | None = None,
    overrides: dict | None = None,
) -> ReviewConfig:
    """Load layered review config: builtin < org < repo < flags.

    Org: ~/.config/codereview/config.yml (if present).
    Repo: <repo>/.codereview/config.yml, or the ``review:`` section of
    the --config file (codereview.yaml). Flags via ``overrides``.
    Raises ConfigError on unreadable/invalid config — callers must fail
    closed to INCONCLUSIVE.
    """
    cfg = ReviewConfig()
    sources: list[str] = []
    org_path = os.path.expanduser("~/.config/codereview/config.yml")
    candidates: list[str] = []
    if os.path.isfile(org_path):
        candidates.append(org_path)
    if repo_root:
        repo_cfg = os.path.join(repo_root, ".codereview", "config.yml")
        if os.path.isfile(repo_cfg):
            candidates.append(repo_cfg)
    explicit = config_path or os.environ.get("CODEREVIEW_CONFIG") or ""
    if explicit and os.path.isfile(explicit):
        data = _load_yaml_file(explicit)
        review_section = data.get("review")
        if isinstance(review_section, dict):
            _apply_review_dict(cfg, review_section, explicit)
            sources.append(explicit + "#review")
        elif any(k in data for k in ("strictness", "profile", "suppress", "size",
                                     "nits", "paths", "escalate", "languages",
                                     "org_packs_path", "packs",
                                     "max_chunk_lines", "max_nits", "min_coverage")):
            # A dedicated review-config file (top-level review keys).
            _apply_review_dict(cfg, data, explicit)
            sources.append(explicit)
    for path in candidates:
        data = _load_yaml_file(path)
        _apply_review_dict(cfg, data, path)
        sources.append(path)
    if overrides:
        _apply_review_dict(cfg, overrides, "flags")
    cfg.sources = sources
    if repo_root:
        cfg.project_standards = read_project_standards(repo_root)
    cfg.config_hash = cfg.compute_hash()
    return cfg

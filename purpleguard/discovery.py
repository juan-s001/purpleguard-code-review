"""Target file discovery respecting .gitignore and .purpleguardignore."""

from __future__ import annotations

import fnmatch
from pathlib import Path
import subprocess

from purpleguard.guardrails import GuardrailViolation

_DEFAULT_IGNORED_DIRS = {
    ".git",
    ".hg",
    ".svn",
    "__pycache__",
    ".pytest_cache",
    ".mypy_cache",
    ".venv",
    "venv",
    "node_modules",
    "dist",
    "build",
    ".terraform",
}

_BINARY_EXTENSIONS = {
    ".png",
    ".jpg",
    ".jpeg",
    ".gif",
    ".ico",
    ".pdf",
    ".zip",
    ".tar",
    ".gz",
    ".bz2",
    ".xz",
    ".whl",
    ".pyc",
    ".so",
    ".dylib",
    ".dll",
    ".exe",
    ".bin",
}


def _load_ignore_patterns(root: Path) -> list[str]:
    patterns: list[str] = []
    for ignore_name in (".gitignore", ".purpleguardignore"):
        ignore_file = root / ignore_name
        if ignore_file.is_file():
            for raw_line in ignore_file.read_text(encoding="utf-8", errors="ignore").splitlines():
                line = raw_line.strip()
                if not line or line.startswith("#"):
                    continue
                patterns.append(line.rstrip("/"))
    return patterns


def _is_ignored(rel_path: str, patterns: list[str]) -> bool:
    parts = rel_path.split("/")
    for pattern in patterns:
        if (
            rel_path == pattern
            or rel_path.startswith(pattern + "/")
            or fnmatch.fnmatch(rel_path, pattern)
            or any(fnmatch.fnmatch(p, pattern) for p in parts)
        ):
            return True
    return False


_TEST_DIR_NAMES = {"tests", "test", "__tests__", "spec", "specs"}


def is_test_path(rel_posix: str) -> bool:
    """Return True if a relative POSIX path looks like a test file or test fixture."""
    parts = [p.lower() for p in rel_posix.split("/")]
    if any(p in _TEST_DIR_NAMES for p in parts[:-1]):
        return True
    name = parts[-1]
    return (
        name.startswith("test_")
        or name.endswith(("_test.py", ".test.js", ".test.ts", ".spec.js", ".spec.ts", "_test.go"))
    )


def discover_files(target: Path, *, exclude_tests: bool = False) -> list[Path]:
    """Return a sorted list of text source/config files under target."""
    resolved = target.resolve()
    if resolved.is_file():
        return [resolved]

    patterns = _load_ignore_patterns(resolved)
    discovered: list[Path] = []

    for path in sorted(resolved.rglob("*")):
        if not path.is_file():
            continue
        rel_parts = path.relative_to(resolved).parts
        if any(part in _DEFAULT_IGNORED_DIRS for part in rel_parts):
            continue
        if path.suffix.lower() in _BINARY_EXTENSIONS:
            continue
        rel_posix = path.relative_to(resolved).as_posix()
        if exclude_tests and is_test_path(rel_posix):
            continue
        if _is_ignored(rel_posix, patterns):
            continue
        discovered.append(path)

    return discovered


def discover_diff_files(target: Path, base_ref: str) -> list[Path]:
    """Discover only files changed relative to base_ref (plus unstaged/untracked files)."""
    resolved = target.resolve()
    repo_dir = resolved.parent if resolved.is_file() else resolved

    # Collect committed diff against base_ref + unstaged + untracked changes
    changed_rel: set[str] = set()
    commands = [
        ["git", "-C", str(repo_dir), "diff", "--name-only", f"{base_ref}...HEAD"],
        ["git", "-C", str(repo_dir), "diff", "--name-only"],
        ["git", "-C", str(repo_dir), "ls-files", "--others", "--exclude-standard"],
    ]
    base_ok = False
    for idx, cmd in enumerate(commands):
        proc = subprocess.run(cmd, capture_output=True, text=True, check=False)
        if idx == 0:
            if proc.returncode != 0:
                raise GuardrailViolation(
                    f"git diff against '{base_ref}' failed: {proc.stderr.strip() or 'invalid git ref'}"
                )
            base_ok = True
        if proc.returncode == 0:
            for line in proc.stdout.splitlines():
                cleaned = line.strip()
                if cleaned:
                    changed_rel.add(cleaned)

    if not base_ok:
        raise GuardrailViolation(f"Unable to compute git diff against '{base_ref}'.")

    # Resolve git top-level so paths work even when scanning a subdirectory
    top_proc = subprocess.run(
        ["git", "-C", str(repo_dir), "rev-parse", "--show-toplevel"],
        capture_output=True,
        text=True,
        check=False,
    )
    git_root = Path(top_proc.stdout.strip()).resolve() if top_proc.returncode == 0 else repo_dir
    patterns = _load_ignore_patterns(repo_dir)

    discovered: list[Path] = []
    for rel in sorted(changed_rel):
        full = (git_root / rel).resolve()
        if not full.is_file():
            continue
        try:
            rel_to_target = full.relative_to(repo_dir)
        except ValueError:
            continue
        if any(part in _DEFAULT_IGNORED_DIRS for part in rel_to_target.parts):
            continue
        if full.suffix.lower() in _BINARY_EXTENSIONS:
            continue
        if _is_ignored(rel_to_target.as_posix(), patterns):
            continue
        discovered.append(full)

    return discovered

"""Target file discovery respecting .gitignore and .purpleguardignore."""

from __future__ import annotations

import fnmatch
from pathlib import Path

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
        if fnmatch.fnmatch(rel_path, pattern) or any(fnmatch.fnmatch(p, pattern) for p in parts):
            return True
    return False


def discover_files(target: Path) -> list[Path]:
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
        if _is_ignored(rel_posix, patterns):
            continue
        discovered.append(path)

    return discovered

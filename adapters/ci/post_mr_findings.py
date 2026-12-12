#!/usr/bin/env python3
"""Thin CI adapter forwarding to `purpleguard ci-comment` for GitLab MRs and GitHub PRs."""

from __future__ import annotations

from pathlib import Path
import sys

REPO_ROOT = Path(__file__).resolve().parent.parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from purpleguard.cli import main as pg_main

if __name__ == "__main__":
    raise SystemExit(pg_main(["ci-comment", *sys.argv[1:]]))

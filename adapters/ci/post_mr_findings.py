#!/usr/bin/env python3
"""Thin CI adapter forwarding to `purpleguard ci-comment` for GitLab MRs and GitHub PRs."""

from __future__ import annotations

import sys

from purpleguard.cli import main as pg_main

if __name__ == "__main__":
    raise SystemExit(pg_main(["ci-comment", *sys.argv[1:]]))

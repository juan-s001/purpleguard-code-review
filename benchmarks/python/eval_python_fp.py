#!/usr/bin/env python3
"""Run PurpleGuard SAST + Secrets + IaC + SCA against pinned real-world OSS Python repos.

Outputs JSON summary (per-rule counts, scan time, files scanned) so findings
can be manually triaged for false-positive rate in benchmarks/python/FP_STUDY.md.
"""

from __future__ import annotations

import argparse
from collections import Counter
import json
from pathlib import Path
import time
from typing import Any

from purpleguard.cli import run_scan


def scan_repo(repo_dir: Path, name: str, engines: list[str]) -> dict[str, Any]:
    t0 = time.perf_counter()
    report = run_scan(repo_dir, selected_engines=engines)
    elapsed = time.perf_counter() - t0
    rule_counts = Counter(f.rule_id for f in report.findings)
    sev_counts = Counter(f.severity.value for f in report.findings)
    sample = [
        {
            "rule_id": f.rule_id,
            "severity": f.severity.value,
            "path": f.location.path,
            "line": f.location.start_line,
            "title": f.title,
        }
        for f in report.findings[:25]
    ]
    return {
        "repo": name,
        "elapsed_sec": round(elapsed, 3),
        "total_findings": len(report.findings),
        "by_severity": dict(sorted(sev_counts.items())),
        "by_rule": dict(rule_counts.most_common()),
        "sample_findings": sample,
    }


def main() -> int:
    parser = argparse.ArgumentParser(description="Scan real Python OSS repos for FP study.")
    parser.add_argument("--repos", nargs="+", required=True, help="Pairs of name=path")
    parser.add_argument("--engines", default="sast,secrets,iac,sca")
    parser.add_argument("--json-out", type=Path, default=None)
    args = parser.parse_args()

    engines = [e.strip() for e in args.engines.split(",") if e.strip()]
    results = []
    for spec in args.repos:
        name, raw_path = spec.split("=", 1)
        results.append(scan_repo(Path(raw_path), name, engines))

    payload = {"engines": engines, "results": results}
    rendered = json.dumps(payload, indent=2)
    if args.json_out:
        args.json_out.write_text(rendered + "\n", encoding="utf-8")
        print(f"Wrote {args.json_out}")
    else:
        print(rendered)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

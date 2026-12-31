#!/usr/bin/env python3
"""Enforce per-group recall, precision, F1, and FPR floors on upstream NIST Juliet results."""

from __future__ import annotations

import json
from pathlib import Path
import sys

STRONG_CWES = ("CWE-190", "CWE-415", "CWE-416")
WEAK_CWES = ("CWE-121", "CWE-122", "CWE-134", "CWE-401", "CWE-404")


def main(argv: list[str]) -> int:
    if len(argv) != 2:
        print(f"Usage: {argv[0]} <juliet-results.json>", file=sys.stderr)
        return 2

    data = json.loads(Path(argv[1]).read_text(encoding="utf-8"))
    agg = data["juliet_aggregate"]
    per_cwe = data["juliet_per_cwe"]
    failures: list[str] = []

    if agg["recall"] < 0.75:
        failures.append(f"Overall recall {agg['recall']:.3f} < floor 0.750")
    if agg["precision"] < 0.85:
        failures.append(f"Overall precision {agg['precision']:.3f} < floor 0.850")
    if agg["f1"] < 0.80:
        failures.append(f"Overall F1 {agg['f1']:.3f} < floor 0.800")

    for cwe in STRONG_CWES:
        r = per_cwe.get(cwe, {}).get("recall", 0.0)
        if r < 0.95:
            failures.append(f"Strong {cwe} recall {r:.3f} < floor 0.950")

    # Weak group floors rise as inter-procedural fixes land (target 0.70 by v1.2.x).
    for cwe in WEAK_CWES:
        r = per_cwe.get(cwe, {}).get("recall", 0.0)
        if r < 0.50:
            failures.append(f"Weak {cwe} recall {r:.3f} < floor 0.500")

    for cwe in ("CWE-134", "CWE-401"):
        fpr = per_cwe.get(cwe, {}).get("fpr", 1.0)
        if fpr > 0.40:
            failures.append(f"{cwe} FPR {fpr:.3f} > ceiling 0.400")

    if failures:
        for msg in failures:
            print(f"FAIL: {msg}", file=sys.stderr)
        return 1

    print(
        f"Juliet floors OK: recall={agg['recall']:.3f}, "
        f"precision={agg['precision']:.3f}, f1={agg['f1']:.3f}"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))

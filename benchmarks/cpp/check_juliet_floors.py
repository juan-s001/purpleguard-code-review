#!/usr/bin/env python3
"""Enforce non-regression floors on the live CI upstream NIST Juliet 1.3 evaluation.

Baseline updated after CWE-131/CWE-129/unary-++ fixes on arichardson/juliet-test-suite-c (400 pairs,
50/CWE round-robin via fetch_corpus.py --from-juliet-dir --max-per-cwe 50):
  aggregate: recall=0.695, precision=0.917, fpr=0.062, f1=0.791
  per-CWE recall:
    CWE-415=1.000, CWE-416=1.000, CWE-134=0.940, CWE-401=0.840,
    CWE-190=0.800, CWE-404=0.520, CWE-122=0.240, CWE-121=0.220

Raise these floors as C/C++ analyzer fixes land; never lower them silently.
"""

from __future__ import annotations

import json
from pathlib import Path
import sys

PER_CWE_RECALL_FLOORS: dict[str, float] = {
    "CWE-415": 0.95,
    "CWE-416": 0.95,
    "CWE-134": 0.90,
    "CWE-401": 0.80,
    "CWE-190": 0.78,
    "CWE-404": 0.50,
    "CWE-122": 0.22,
    "CWE-121": 0.20,
}


def main(argv: list[str]) -> int:
    if len(argv) != 2:
        print(f"Usage: {argv[0]} <juliet-results.json>", file=sys.stderr)
        return 2

    data = json.loads(Path(argv[1]).read_text(encoding="utf-8"))
    agg = data["juliet_aggregate"]
    per_cwe = data["juliet_per_cwe"]
    failures: list[str] = []

    if agg["recall"] < 0.68:
        failures.append(f"Overall recall {agg['recall']:.3f} < floor 0.680")
    if agg["precision"] < 0.90:
        failures.append(f"Overall precision {agg['precision']:.3f} < floor 0.900")
    if agg["f1"] < 0.78:
        failures.append(f"Overall F1 {agg['f1']:.3f} < floor 0.780")

    for cwe, floor in PER_CWE_RECALL_FLOORS.items():
        r = per_cwe.get(cwe, {}).get("recall", 0.0)
        if r < floor:
            failures.append(f"{cwe} recall {r:.3f} < floor {floor:.3f}")

    for cwe, ceiling in (("CWE-134", 0.36), ("CWE-401", 0.05)):
        fpr = per_cwe.get(cwe, {}).get("fpr", 1.0)
        if fpr > ceiling:
            failures.append(f"{cwe} FPR {fpr:.3f} > ceiling {ceiling:.3f}")

    if failures:
        for msg in failures:
            print(f"FAIL: {msg}", file=sys.stderr)
        return 1

    print(
        f"Juliet floors OK: recall={agg['recall']:.3f}, "
        f"precision={agg['precision']:.3f}, fpr={agg['fpr']:.3f}, f1={agg['f1']:.3f}"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))

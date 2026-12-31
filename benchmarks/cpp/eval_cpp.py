#!/usr/bin/env python3
"""Evaluate PurpleGuard C/C++ heuristic analyzer against either:
- the built-in synthetic suite (208 Juliet-modeled template pairs + 12 CVE-inspired patterns), OR
- an imported upstream NIST SARD Juliet 1.3 sample (400 pairs via `fetch_corpus.py --from-juliet-dir`).

Computes per-CWE Recall (TPR), False Positive Rate (FPR), Precision, F1,
throughput (files/sec), and median latency, and generates benchmarks/cpp/RESULTS.md.
"""

from __future__ import annotations

import argparse
from collections import defaultdict
from datetime import datetime, timezone
import json
from pathlib import Path
import shutil
import statistics
import sys
import time
from typing import Any

REPO_ROOT = Path(__file__).resolve().parent.parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from benchmarks.cpp.fetch_corpus import CORPUS_ROOT, build_corpus
from purpleguard import __version__
from purpleguard.engines.sast import SASTEngine
from purpleguard.models import ScanContext

# CWE family equivalence for scoring Juliet/CVE detections cleanly
_CWE_EQUIV: dict[str, set[str]] = {
    "CWE-121": {"CWE-121", "CWE-787", "CWE-120", "CWE-676", "CWE-242"},
    "CWE-787": {"CWE-787", "CWE-121", "CWE-120", "CWE-242"},
    "CWE-122": {"CWE-122", "CWE-190", "CWE-787"},
    "CWE-190": {"CWE-190", "CWE-122"},
    "CWE-401": {"CWE-401", "CWE-404", "CWE-775"},
    "CWE-404": {"CWE-404", "CWE-401", "CWE-775"},
    "CWE-775": {"CWE-775", "CWE-404", "CWE-401"},
    "CWE-415": {"CWE-415"},
    "CWE-416": {"CWE-416"},
    "CWE-134": {"CWE-134"},
}


def _matches_cwe(expected_cwe: str, detected_cwes: set[str]) -> bool:
    allowed = _CWE_EQUIV.get(expected_cwe, {expected_cwe})
    return bool(allowed & detected_cwes)


def _metrics(tp: int, fn: int, fp: int, tn: int) -> dict[str, Any]:
    recall = tp / (tp + fn) if (tp + fn) else 0.0
    precision = tp / (tp + fp) if (tp + fp) else 1.0
    fpr = fp / (fp + tn) if (fp + tn) else 0.0
    f1 = (2 * precision * recall / (precision + recall)) if (precision + recall) else 0.0
    return {
        "tp": tp,
        "fn": fn,
        "fp": fp,
        "tn": tn,
        "recall": round(recall, 4),
        "precision": round(precision, 4),
        "fpr": round(fpr, 4),
        "f1": round(f1, 4),
    }


def evaluate_corpus(corpus_root: Path = CORPUS_ROOT) -> dict[str, Any]:
    manifest_path = corpus_root / "manifest.json"
    if not manifest_path.is_file():
        build_corpus(corpus_root)
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    pairs = manifest["pairs"]

    engine = SASTEngine()
    latencies_ms: list[float] = []

    juliet_counts: dict[str, dict[str, int]] = defaultdict(lambda: {"tp": 0, "fn": 0, "fp": 0, "tn": 0})
    cve_results: list[dict[str, Any]] = []
    missed_cases: list[dict[str, Any]] = []
    fp_cases: list[dict[str, Any]] = []

    def _scan_one(path: Path) -> set[str]:
        t0 = time.perf_counter()
        res = engine.run(ScanContext(target=path.parent, files=[path]))
        latencies_ms.append((time.perf_counter() - t0) * 1000.0)
        cwes: set[str] = set()
        for f in res.findings:
            cwes.update(f.cwe)
        return cwes

    t_start = time.perf_counter()
    for pair in pairs:
        bad_path = corpus_root / pair["bad_path"]
        good_path = corpus_root / pair["good_path"]
        expected_cwe = pair["cwe"]

        bad_cwes = _scan_one(bad_path)
        good_cwes = _scan_one(good_path)

        bad_hit = _matches_cwe(expected_cwe, bad_cwes)
        is_upstream = manifest.get("corpus_kind") == "upstream-nist-juliet"
        # On upstream NIST Juliet, score FP per-CWE (standard SARD protocol so harness helpers like
        # strcpy(data, "A String") in a CWE-401 testcase don't count as CWE-401 false positives).
        good_hit = _matches_cwe(expected_cwe, good_cwes) if is_upstream else bool(good_cwes)

        if pair["suite"] == "juliet":
            bucket = juliet_counts[expected_cwe]
            if bad_hit:
                bucket["tp"] += 1
            else:
                bucket["fn"] += 1
                missed_cases.append({"id": pair["id"], "cwe": expected_cwe, "suite": "juliet"})
            if good_hit:
                bucket["fp"] += 1
                fp_cases.append({"id": pair["id"], "cwe": expected_cwe, "suite": "juliet", "detected": sorted(good_cwes)})
            else:
                bucket["tn"] += 1
        else:
            cve_results.append(
                {
                    "id": pair["id"],
                    "project": pair.get("project", ""),
                    "cwe": expected_cwe,
                    "title": pair.get("title", ""),
                    "bad_detected": bad_hit,
                    "good_clean": not good_hit,
                    "detected_bad_cwes": sorted(bad_cwes),
                    "detected_good_cwes": sorted(good_cwes),
                }
            )
            if not bad_hit:
                missed_cases.append({"id": pair["id"], "cwe": expected_cwe, "suite": "cve", "title": pair.get("title", "")})
            if good_hit:
                fp_cases.append({"id": pair["id"], "cwe": expected_cwe, "suite": "cve", "detected": sorted(good_cwes)})

    total_elapsed_s = max(1e-6, time.perf_counter() - t_start)
    total_files = len(latencies_ms)
    files_per_sec = round(total_files / total_elapsed_s, 1)
    median_ms = round(statistics.median(latencies_ms), 3) if latencies_ms else 0.0
    sorted_lat = sorted(latencies_ms)
    p95_ms = round(sorted_lat[int(0.95 * (len(sorted_lat) - 1))], 3) if sorted_lat else 0.0

    # Aggregate Juliet metrics
    juliet_per_cwe: dict[str, dict[str, Any]] = {}
    j_tp = j_fn = j_fp = j_tn = 0
    for cwe in sorted(juliet_counts.keys()):
        c = juliet_counts[cwe]
        juliet_per_cwe[cwe] = _metrics(c["tp"], c["fn"], c["fp"], c["tn"])
        j_tp += c["tp"]
        j_fn += c["fn"]
        j_fp += c["fp"]
        j_tn += c["tn"]

    # Aggregate CVE metrics
    c_tp = sum(1 for r in cve_results if r["bad_detected"])
    c_fn = sum(1 for r in cve_results if not r["bad_detected"])
    c_fp = sum(1 for r in cve_results if not r["good_clean"])
    c_tn = sum(1 for r in cve_results if r["good_clean"])

    external_tools = {
        tool: bool(shutil.which(tool))
        for tool in ("cppcheck", "flawfinder", "semgrep")
    }

    return {
        "tool": "purpleguard",
        "version": __version__,
        "generated_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "corpus": {
            "kind": manifest.get("corpus_kind", "synthetic-regression-suite"),
            "juliet_pairs": manifest["juliet_pair_count"],
            "cve_pairs": manifest["cve_pair_count"],
            "total_files_scanned": total_files,
        },
        "performance": {
            "total_seconds": round(total_elapsed_s, 3),
            "files_per_sec": files_per_sec,
            "median_ms_per_file": median_ms,
            "p95_ms_per_file": p95_ms,
        },
        "juliet_aggregate": _metrics(j_tp, j_fn, j_fp, j_tn),
        "juliet_per_cwe": juliet_per_cwe,
        "cve_aggregate": _metrics(c_tp, c_fn, c_fp, c_tn),
        "cve_results": cve_results,
        "missed_cases": missed_cases,
        "false_positives": fp_cases,
        "external_tools_detected": external_tools,
    }


def render_results_markdown(data: dict[str, Any]) -> str:
    ja = data["juliet_aggregate"]
    ca = data["cve_aggregate"]
    perf = data["performance"]
    corpus = data["corpus"]

    is_upstream = corpus.get("kind") == "upstream-nist-juliet"
    suite_label = "Upstream NIST Juliet C/C++" if is_upstream else "Synthetic Juliet-Modeled Templates"
    cve_label = "Minimal CVE-Inspired Patterns"

    scope_note = (
        "> **Upstream NIST SARD Juliet C/C++ 1.3 Benchmark**: The numbers below measure PurpleGuard against **real upstream NIST Juliet C/C++ single-file testcases** imported via `fetch_corpus.py --from-juliet-dir` (sampled round-robin across distinct subtypes per CWE, with `#ifndef OMITBAD`/`#ifndef OMITGOOD` split cleanly using nested-preprocessor tracking and standard per-CWE FP scoring)."
        if is_upstream
        else "> **Scope & Honesty Note**: The default numbers below measure PurpleGuard against its **built-in synthetic C/C++ regression suite** (208 Juliet-modeled template pairs + 12 minimal CVE-inspired stand-in patterns). They are **not** upstream NIST SARD Juliet zip results or verbatim upstream CVE source files. To evaluate against real NIST Juliet, run `python3 benchmarks/cpp/fetch_corpus.py --from-juliet-dir /path/to/C/testcases && python3 benchmarks/cpp/eval_cpp.py`."
    )

    lines: list[str] = [
        "# PurpleGuard C/C++ Memory-Safety & Taint Benchmark",
        "",
        scope_note,
        "",
        f"- **PurpleGuard Version**: `{data['version']}` (C/C++ AST Engine)",
        f"- **Corpus**: **{corpus['juliet_pairs']} {suite_label}** + **{corpus['cve_pairs']} {cve_label}** ({corpus['total_files_scanned']} files total)",
        f"- **Throughput**: **{perf['files_per_sec']} files/sec** (median `{perf['median_ms_per_file']} ms/file`, p95 `{perf['p95_ms_per_file']} ms/file`)",
        "",
        "## Aggregate Summary",
        "",
        "| Suite | Pairs | TP | FN | FP | TN | Recall (TPR) | FPR (Patched) | Precision | F1 |",
        "|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|",
        f"| **{suite_label}** | {corpus['juliet_pairs']} | {ja['tp']} | {ja['fn']} | {ja['fp']} | {ja['tn']} | **{ja['recall']:.3f}** | **{ja['fpr']:.3f}** | **{ja['precision']:.3f}** | **{ja['f1']:.3f}** |",
        f"| **{cve_label}** | {corpus['cve_pairs']} | {ca['tp']} | {ca['fn']} | {ca['fp']} | {ca['tn']} | **{ca['recall']:.3f}** | **{ca['fpr']:.3f}** | **{ca['precision']:.3f}** | **{ca['f1']:.3f}** |",
        "",
        f"## {suite_label} Breakdown by CWE",
        "",
        "| CWE | TP | FN | FP | TN | Recall | FPR | Precision | F1 |",
        "|---|---:|---:|---:|---:|---:|---:|---:|---:|",
    ]
    for cwe, m in data["juliet_per_cwe"].items():
        lines.append(
            f"| `{cwe}` | {m['tp']} | {m['fn']} | {m['fp']} | {m['tn']} | "
            f"{m['recall']:.3f} | {m['fpr']:.3f} | {m['precision']:.3f} | {m['f1']:.3f} |"
        )

    lines.extend([
        "",
        "## Minimal CVE-Inspired Pattern Pairs (Synthetic Stand-Ins)",
        "",
        "| Pattern ID | Reference | CWE | Vulnerable Detected | Patched Clean | Description |",
        "|---|---|---|:---:|:---:|---|",
    ])
    for r in data["cve_results"]:
        bad_icon = "PASS" if r["bad_detected"] else "MISS"
        good_icon = "PASS" if r["good_clean"] else "FP"
        lines.append(
            f"| `{r['id']}` | {r['project']} | `{r['cwe']}` | {bad_icon} | {good_icon} | {r['title']} |"
        )

    lines.extend([
        "",
        "## Known Failure Cases & Honest Limitations",
        "",
    ])
    if not data["missed_cases"] and not data["false_positives"]:
        lines.append("_No missed cases or false positives on the current corpus._")
    else:
        for mc in data["missed_cases"]:
            title = f" — {mc['title']}" if mc.get("title") else ""
            lines.append(f"- **Missed ({mc['suite']})**: `{mc['id']}` (`{mc['cwe']}`){title}")
        for fp in data["false_positives"]:
            lines.append(f"- **False Positive ({fp['suite']})**: `{fp['id']}` (`{fp['cwe']}`) flagged `{', '.join(fp['detected'])}`")

    lines.extend([
        "",
        "### Architectural Boundaries (Documented Honestly)",
        "- **Pointer aliasing (`b = a; free(a); return b->len;`)**: Single-variable intra-procedural lifetime tracking does not yet build full points-to / alias sets across arbitrary pointer copies or heap structs.",
        "- **Cross-translation-unit dataflow**: Analysis is per-file; callers in `a.c` passing tainted lengths to callees in `b.c` require link-time/whole-program call graphs (e.g., CodeQL/Coverity, whose SARIF outputs PurpleGuard can ingest via `--import-sarif`).",
        "- **Path-sensitive symbolic constraints**: Complex arithmetic inequalities across nested loops/branches are approximated conservatively to prioritize zero false positives.",
        "",
        "## Reproducing Locally",
        "",
        "```bash",
        "python3 benchmarks/cpp/fetch_corpus.py",
        "python3 benchmarks/cpp/eval_cpp.py --write-results",
        "```",
    ])

    return "\n".join(lines) + "\n"


def main() -> int:
    parser = argparse.ArgumentParser(description="Run PurpleGuard C/C++ Juliet + CVE benchmark.")
    parser.add_argument("--corpus", type=Path, default=CORPUS_ROOT)
    parser.add_argument("--rebuild", action="store_true", help="Regenerate corpus before evaluating.")
    parser.add_argument(
        "--write-results",
        action="store_true",
        help="Write benchmarks/cpp/RESULTS.md.",
    )
    parser.add_argument("--json-out", type=Path, default=None, help="Optional JSON metrics output path.")
    args = parser.parse_args()

    if args.rebuild or not (args.corpus / "manifest.json").is_file():
        build_corpus(args.corpus)

    data = evaluate_corpus(args.corpus)
    md = render_results_markdown(data)

    if args.write_results:
        out_md = Path(__file__).resolve().parent / "RESULTS.md"
        out_md.write_text(md, encoding="utf-8")
        print(f"Wrote {out_md}")
    else:
        print(md)

    if args.json_out is not None:
        args.json_out.parent.mkdir(parents=True, exist_ok=True)
        args.json_out.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")

    return 0


if __name__ == "__main__":
    raise SystemExit(main())

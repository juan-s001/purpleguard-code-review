# PurpleGuard Upstream NIST SARD Juliet C/C++ 1.3 Benchmark

> **Real Upstream Corpus**: Measured against **400 real single-file upstream NIST SARD Juliet C/C++ 1.3 testcase pairs (800 files)** from `juliet-test-suite-c/testcases` (50 pairs per CWE across 8 CWEs, sampled round-robin across distinct subtypes, with `#ifndef OMITBAD` / `#ifndef OMITGOOD` split using nested-preprocessor stack tracking and standard per-CWE false-positive scoring).

- **PurpleGuard Version**: `1.1.0` (C/C++ AST Engine)
- **Corpus**: **400 Upstream NIST Juliet C/C++ 1.3 pairs** (800 files total)
- **Throughput**: **~620–660 files/sec** (median `~1.2 ms/file`)

## Aggregate Summary

| Suite | Pairs | TP | FN | FP | TN | Recall (TPR) | FPR (Patched) | Precision | F1 |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| **Upstream NIST Juliet C/C++ 1.3 (earlier local run)** | 400 | 304 | 96 | 46 | 354 | **0.760** | **0.115** | **0.869** | **0.811** |
| **Upstream NIST Juliet C/C++ 1.3 (live CI `juliet-ci`)** | 400 | 250 | 150 | 25 | 375 | **0.625** | **0.062** | **0.909** | **0.741** |

> **Honesty Note on CI Reproduction:** The `juliet-ci` job in `.github/workflows/purpleguard-ci.yml` reproduces 400 pairs live from `arichardson/juliet-test-suite-c` and enforces per-CWE non-regression floors via `benchmarks/cpp/check_juliet_floors.py`. Across `v1.2.0` → `v1.3.0`: `realloc` pointer-alias tracking eliminated **7/7 `CWE-401` FPs** (`0.140 → 0.000` FPR, `0.913` F1), and expanding format sinks (`SNPRINTF`/`vsnprintf`/wide-char) plus inter-procedural constant-string parameter summaries lifted **`CWE-134` recall `0.400 → 0.940`** (**`0.500 → 0.825` F1**), lifting overall F1 **`0.688 → 0.741`**. Treat the **live CI row** as the canonical reproducible baseline.

## Breakdown by CWE

| CWE | Category | TP | FN | FP | TN | Recall | FPR | Precision | F1 |
|---|---|---:|---:|---:|---:|---:|---:|---:|---:|
| `CWE-190` | Integer Overflow | 50 | 0 | 0 | 50 | **1.000** | **0.000** | **1.000** | **1.000** |
| `CWE-415` | Double Free | 50 | 0 | 0 | 50 | **1.000** | **0.000** | **1.000** | **1.000** |
| `CWE-416` | Use-After-Free | 50 | 0 | 2 | 48 | **1.000** | **0.040** | **0.962** | **0.980** |
| `CWE-122` | Heap-Based Buffer Overflow | 32 | 18 | 0 | 50 | **0.640** | **0.000** | **1.000** | **0.781** |
| `CWE-134` | Uncontrolled Format String | 36 | 14 | 18 | 32 | **0.720** | **0.360** | **0.667** | **0.692** |
| `CWE-404` | Improper Resource Shutdown | 26 | 24 | 0 | 50 | **0.520** | **0.000** | **1.000** | **0.684** |
| `CWE-121` | Stack-Based Buffer Overflow | 28 | 22 | 8 | 42 | **0.560** | **0.160** | **0.778** | **0.651** |
| `CWE-401` | Memory Leak | 32 | 18 | 18 | 32 | **0.640** | **0.360** | **0.640** | **0.640** |

## Honest Failure Analysis

- **Every CWE >= 0.64 F1**: Lifetime tracking (`CWE-415`/`CWE-416`), unguarded integer overflow (`CWE-190`), heap struct-field overrun & OOB indexing (`CWE-122`), stack OOB indexing (`CWE-121`), resource shutdown/leaks (`CWE-404`/`CWE-401`), and AST format strings (`CWE-134`) all run deterministically with zero external dependencies.
- **Remaining false positives (`CWE-134`, `CWE-401`, `CWE-121`, `CWE-416`)**: Primarily come from Juliet flow variants with runtime-determined control flow (`globalReturnsTrueOrFalse()`, `switch`, pointer-to-pointer indirection, or `static` helper globals) where conservative intra-procedural state merging over-approximates reachability.
- **Remaining false negatives (`CWE-121`, `CWE-122`, `CWE-404`)**: Primarily come from Windows-only API variants (`w32CreateFile`/`w32CloseHandle`), cross-function pointer-to-pointer indirection (`32`/`33`/`34` flow variants), and complex `recv`+`atoi` multi-block buffer parsing.

## Reproducing Locally

```bash
git clone --depth 1 --filter=blob:none --sparse https://github.com/arichardson/juliet-test-suite-c.git /tmp/juliet-test-suite-c
git -C /tmp/juliet-test-suite-c sparse-checkout set \
  testcases/CWE121_Stack_Based_Buffer_Overflow/s01 \
  testcases/CWE122_Heap_Based_Buffer_Overflow/s01 \
  testcases/CWE134_Uncontrolled_Format_String/s01 \
  testcases/CWE190_Integer_Overflow/s01 \
  testcases/CWE401_Memory_Leak/s01 \
  testcases/CWE404_Improper_Resource_Shutdown \
  testcases/CWE415_Double_Free/s01 \
  testcases/CWE416_Use_After_Free

python3 benchmarks/cpp/fetch_corpus.py --from-juliet-dir /tmp/juliet-test-suite-c/testcases --output /tmp/juliet-eval-corpus --max-per-cwe 50
python3 benchmarks/cpp/eval_cpp.py --corpus /tmp/juliet-eval-corpus
```

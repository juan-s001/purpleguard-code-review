# PurpleGuard Upstream NIST SARD Juliet C/C++ 1.3 Benchmark

> **Real Upstream Corpus**: Measured against **400 real single-file upstream NIST SARD Juliet C/C++ 1.3 testcase pairs (800 files)** from `juliet-test-suite-c/testcases` (50 pairs per CWE across 8 CWEs, sampled round-robin across distinct subtypes, with `#ifndef OMITBAD` / `#ifndef OMITGOOD` split using nested-preprocessor stack tracking and standard per-CWE false-positive scoring).

- **PurpleGuard Version**: `1.3.2` (C/C++ heuristic memory-safety analyzer)
- **Corpus**: **400 Upstream NIST Juliet C/C++ 1.3 pairs** (800 files total)
- **Throughput**: **~620–660 files/sec** (median `~1.2 ms/file`)

## Aggregate Summary

| Suite | Pairs | TP | FN | FP | TN | Recall (TPR) | FPR (Patched) | Precision | F1 |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| **Upstream NIST Juliet C/C++ 1.3 (live CI `juliet-ci`, canonical)** | 400 | 250 | 150 | 25 | 375 | **0.625** | **0.062** | **0.909** | **0.741** |
| *Earlier local run (historical, non-canonical)* | 400 | 304 | 96 | 46 | 354 | *0.760* | *0.115* | *0.869* | *0.811* |

> **Honesty Note on CI Reproduction:** The `juliet-ci` job in `.github/workflows/purpleguard-ci.yml` reproduces 400 pairs live from `arichardson/juliet-test-suite-c` and enforces per-CWE non-regression floors via `benchmarks/cpp/check_juliet_floors.py`. Across `v1.2.0` → `v1.3.0`: `realloc` pointer-alias tracking eliminated **7/7 `CWE-401` FPs** (`0.140 → 0.000` FPR, `0.913` F1), and expanding format sinks (`SNPRINTF`/`vsnprintf`/wide-char) plus inter-procedural constant-string parameter summaries lifted **`CWE-134` recall `0.400 → 0.940`** (**`0.500 → 0.825` F1**), lifting overall F1 **`0.688 → 0.741`**. The per-CWE table below reflects **only the canonical live CI run**.

## Breakdown by CWE (Live CI `juliet-ci`)

| CWE | Category | TP | FN | FP | TN | Recall | FPR | Precision | F1 |
|---|---|---:|---:|---:|---:|---:|---:|---:|---:|
| `CWE-415` | Double Free | 50 | 0 | 0 | 50 | **1.000** | **0.000** | **1.000** | **1.000** |
| `CWE-416` | Use-After-Free | 50 | 0 | 2 | 48 | **1.000** | **0.040** | **0.962** | **0.980** |
| `CWE-401` | Memory Leak | 42 | 8 | 0 | 50 | **0.840** | **0.000** | **1.000** | **0.913** |
| `CWE-134` | Uncontrolled Format String | 47 | 3 | 17 | 33 | **0.940** | **0.340** | **0.734** | **0.825** |
| `CWE-404` | Improper Resource Shutdown | 26 | 24 | 0 | 50 | **0.520** | **0.000** | **1.000** | **0.684** |
| `CWE-190` | Integer Overflow | 24 | 26 | 0 | 50 | **0.480** | **0.000** | **1.000** | **0.649** |
| `CWE-121` | Stack-Based Buffer Overflow | 8 | 42 | 3 | 47 | **0.160** | **0.060** | **0.727** | **0.262** |
| `CWE-122` | Heap-Based Buffer Overflow | 3 | 47 | 3 | 47 | **0.060** | **0.060** | **0.500** | **0.107** |

## Honest Failure Analysis

- **Strong families (`0.825–1.000` F1)**: Lifetime tracking (`CWE-415`, `CWE-416`), memory leak detection (`CWE-401`, `0.000` FPR), and uncontrolled format strings (`CWE-134`, `0.940` recall / `0.340` FPR).
- **Weak families (`CWE-121`, `CWE-122`, `CWE-190`)**: Buffer-overflow recall is currently low (`0.160` stack, `0.060` heap) because many Juliet variants copy across `alloca`/`malloc`/`char data[N]` buffers using pointer indirection, wide strings, or `memcpy`/`memmove`/`strncpy`/`strcpy` flows without full buffer-size data-flow tracking. `CWE-190` has `0.000` FPR (`1.000` precision) at `0.480` recall.
- **Resource shutdown (`CWE-404`, `0.520` recall, `0.000` FPR)**: Misses primarily come from Windows-only API variants (`w32CreateFile`/`w32CloseHandle`) and mismatched cross-function close patterns (`open`/`fclose`).
- **Remaining false positives (`CWE-134` at `0.340` FPR)**: Mostly wide-char (`wchar_t`) format variants and Juliet flow variants with runtime-determined control flow where conservative intra-procedural analysis over-approximates reachability.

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

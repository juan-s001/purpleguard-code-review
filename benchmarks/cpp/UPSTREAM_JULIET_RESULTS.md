# PurpleGuard Upstream NIST SARD Juliet C/C++ 1.3 Benchmark

> **Real Upstream Corpus**: Measured against **400 real single-file upstream NIST SARD Juliet C/C++ 1.3 testcase pairs (800 files)** from `juliet-test-suite-c/testcases` (50 pairs per CWE across 8 CWEs, sampled round-robin across distinct subtypes, with `#ifndef OMITBAD` / `#ifndef OMITGOOD` split using nested-preprocessor stack tracking and standard per-CWE false-positive scoring).

- **PurpleGuard Version**: `1.1.0` (C/C++ AST Engine)
- **Corpus**: **400 Upstream NIST Juliet C/C++ 1.3 pairs** (800 files total)
- **Throughput**: **593–807 files/sec** (median `~1.0 ms/file`)

## Aggregate Summary

| Suite | Pairs | TP | FN | FP | TN | Recall (TPR) | FPR (Patched) | Precision | F1 |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| **Upstream NIST Juliet C/C++ 1.3** | 400 | 198 | 202 | 46 | 354 | **0.495** | **0.115** | **0.812** | **0.615** |

## Breakdown by CWE

| CWE | Category | TP | FN | FP | TN | Recall | FPR | Precision | F1 |
|---|---|---:|---:|---:|---:|---:|---:|---:|---:|
| `CWE-415` | Double Free | 50 | 0 | 0 | 50 | **1.000** | **0.000** | **1.000** | **1.000** |
| `CWE-416` | Use-After-Free | 50 | 0 | 2 | 48 | **1.000** | **0.040** | **0.962** | **0.980** |
| `CWE-134` | Uncontrolled Format String | 36 | 14 | 18 | 32 | **0.720** | **0.360** | **0.667** | **0.692** |
| `CWE-404` | Improper Resource Shutdown | 26 | 24 | 0 | 50 | **0.520** | **0.000** | **1.000** | **0.684** |
| `CWE-401` | Memory Leak | 32 | 18 | 18 | 32 | **0.640** | **0.360** | **0.640** | **0.640** |
| `CWE-121` | Stack-Based Buffer Overflow | 4 | 46 | 8 | 42 | 0.080 | 0.160 | 0.333 | 0.129 |
| `CWE-122` | Heap-Based Buffer Overflow | 0 | 50 | 0 | 50 | 0.000 | 0.000 | 1.000 | 0.000 |
| `CWE-190` | Integer Overflow | 0 | 50 | 0 | 50 | 0.000 | 0.000 | 1.000 | 0.000 |

## Honest Failure Analysis

- **Strongest areas (`CWE-415`, `CWE-416`, `CWE-404`, `CWE-134`, `CWE-401`)**: Lifetime tracking (double-free & use-after-free), normal/early-return resource leak detection, and AST format-string analysis with constant-string tracking perform strongly across Juliet's control-flow variants (`01`–`18`).
- **Remaining false positives (`CWE-134`, `CWE-401`, `CWE-416`)**: Primarily come from Juliet flow variants with indirect/runtime-determined control flow (`globalReturnsTrueOrFalse()`, `switch`, pointer-to-pointer indirection, or `static` helper globals) where conservative intra-procedural state merging over-approximates reachability.
- **Low recall on `CWE-121`, `CWE-122`, `CWE-190`**: Upstream Juliet `CWE-121` (e.g., `CWE129` improper array index from `recv`/`fscanf`), `CWE-122` (`char_type_overrun_memcpy` struct-size mismatch), and `CWE-190` (`char_max_add` / `fscanf_multiply` without an allocation sink) rely on **symbolic value-range / abstract interpretation** and type-size resolution rather than allocation-sink taint tracking.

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

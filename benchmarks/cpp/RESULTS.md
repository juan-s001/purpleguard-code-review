# PurpleGuard C/C++ Memory-Safety & Taint Regression Benchmark

> **Scope & Honesty Note**: The default numbers below measure PurpleGuard against its **built-in synthetic C/C++ regression suite** (208 Juliet-modeled template pairs + 12 minimal CVE-inspired stand-in patterns). They are **not** upstream NIST SARD Juliet zip results or verbatim upstream CVE source files. To evaluate against real NIST Juliet, run `python3 benchmarks/cpp/fetch_corpus.py --from-juliet-dir /path/to/C/testcases && python3 benchmarks/cpp/eval_cpp.py`.

- **PurpleGuard Version**: `1.1.0` (C/C++ AST Engine)
- **Corpus**: **208 Synthetic Juliet-Modeled Templates** + **12 Minimal CVE-Inspired Patterns** (440 files total)
- **Throughput**: **2068.9 files/sec** (median `0.439 ms/file`, p95 `0.726 ms/file`)

## Aggregate Summary

| Suite | Pairs | TP | FN | FP | TN | Recall (TPR) | FPR (Patched) | Precision | F1 |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| **Synthetic Juliet-Modeled Templates** | 208 | 208 | 0 | 0 | 208 | **1.000** | **0.000** | **1.000** | **1.000** |
| **Minimal CVE-Inspired Patterns** | 12 | 11 | 1 | 0 | 12 | **0.917** | **0.000** | **1.000** | **0.957** |

## Synthetic Juliet-Modeled Templates Breakdown by CWE

| CWE | TP | FN | FP | TN | Recall | FPR | Precision | F1 |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| `CWE-121` | 26 | 0 | 0 | 26 | 1.000 | 0.000 | 1.000 | 1.000 |
| `CWE-122` | 26 | 0 | 0 | 26 | 1.000 | 0.000 | 1.000 | 1.000 |
| `CWE-134` | 26 | 0 | 0 | 26 | 1.000 | 0.000 | 1.000 | 1.000 |
| `CWE-190` | 26 | 0 | 0 | 26 | 1.000 | 0.000 | 1.000 | 1.000 |
| `CWE-401` | 26 | 0 | 0 | 26 | 1.000 | 0.000 | 1.000 | 1.000 |
| `CWE-415` | 26 | 0 | 0 | 26 | 1.000 | 0.000 | 1.000 | 1.000 |
| `CWE-416` | 26 | 0 | 0 | 26 | 1.000 | 0.000 | 1.000 | 1.000 |
| `CWE-787` | 26 | 0 | 0 | 26 | 1.000 | 0.000 | 1.000 | 1.000 |

## Minimal CVE-Inspired Pattern Pairs (Synthetic Stand-Ins)

| Pattern ID | Reference | CWE | Vulnerable Detected | Patched Clean | Description |
|---|---|---|:---:|:---:|---|
| `CVE-2023-38545-curl` | curl | `CWE-787` | PASS | PASS | SOCKS5 heap/stack buffer overflow when hostname exceeds buffer |
| `CVE-2022-3786-openssl` | OpenSSL | `CWE-787` | PASS | PASS | X.509 punycode decode off-by-one stack buffer write |
| `CVE-2022-37434-zlib` | zlib | `CWE-190` | PASS | PASS | inflate() extra-field integer wraparound before heap allocation |
| `CVE-2019-7317-libpng` | libpng | `CWE-416` | PASS | PASS | png_image_free() use-after-free on opaque pointer |
| `CVE-2020-13435-sqlite` | SQLite | `CWE-190` | PASS | PASS | Integer overflow in expression allocation count * elem_size |
| `pattern-cwe190-malloc-plus-one` | synthetic-pattern | `CWE-190` | PASS | PASS | Heap allocation size + 1 integer wraparound pattern |
| `CVE-2023-38408-openssh` | OpenSSH | `CWE-415` | PASS | PASS | Double-free on error cleanup path in PKCS#11 helper |
| `CVE-2015-7547-glibc` | glibc | `CWE-121` | PASS | PASS | DNS resolver stack buffer overflow on oversized response copy |
| `CVE-2017-7529-nginx` | nginx | `CWE-404` | PASS | PASS | File descriptor / handle leak on range-filter error return |
| `CVE-2022-25236-expat` | Expat | `CWE-134` | PASS | PASS | Format string vulnerability in diagnostic logger |
| `CVE-2022-1473-openssl` | OpenSSL | `CWE-401` | PASS | PASS | Memory leak in OPENSSL_LH_flush error return path |
| `CVE-2021-3517-libxml2-alias` | libxml2 | `CWE-416` | MISS | PASS | Aliased-pointer use-after-free (known limitation: alias tracking) |

## Known Failure Cases & Honest Limitations

- **Missed (cve)**: `CVE-2021-3517-libxml2-alias` (`CWE-416`) — Aliased-pointer use-after-free (known limitation: alias tracking)

### Architectural Boundaries (Documented Honestly)
- **Pointer aliasing (`b = a; free(a); return b->len;`)**: Single-variable intra-procedural lifetime tracking does not yet build full points-to / alias sets across arbitrary pointer copies or heap structs.
- **Cross-translation-unit dataflow**: Analysis is per-file; callers in `a.c` passing tainted lengths to callees in `b.c` require link-time/whole-program call graphs (e.g., CodeQL/Coverity, whose SARIF outputs PurpleGuard can ingest via `--import-sarif`).
- **Path-sensitive symbolic constraints**: Complex arithmetic inequalities across nested loops/branches are approximated conservatively to prioritize zero false positives.

## Reproducing Locally

```bash
python3 benchmarks/cpp/fetch_corpus.py
python3 benchmarks/cpp/eval_cpp.py --write-results
```

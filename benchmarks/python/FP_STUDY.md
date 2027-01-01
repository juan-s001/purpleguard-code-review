# Real-World Python OSS Noise & False-Positive Study

Executed on **2026-12-31** with `PurpleGuard v1.1.1` (`--engines sast,secrets,iac,sca`, 100% offline, default rules, **no** `purpleguard.toml` suppressions).

## Reproduce

```bash
mkdir -p /tmp/oss-fp
git clone --depth 1 https://github.com/pallets/click.git /tmp/oss-fp/click
git clone --depth 1 https://github.com/pallets/itsdangerous.git /tmp/oss-fp/itsdangerous
git clone --depth 1 https://github.com/psf/requests.git /tmp/oss-fp/requests

PYTHONPATH=. python3 benchmarks/python/eval_python_fp.py \
  --repos click=/tmp/oss-fp/click itsdangerous=/tmp/oss-fp/itsdangerous requests=/tmp/oss-fp/requests \
  --json-out /tmp/oss-fp-results.json
```

## Summary Results

| Repo | Scan Time | Default Findings | With `--exclude-tests` | Noise Reduction | Critical | High | Medium | Low | Info | Top Rules (Default) |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | --- |
| `pallets/click` | 3.47s | **21** | **19** | -9.5% | 2 | 0 | 0 | 6 | 13 | `cwe-617` (13), `cwe-703` (6), `cwe-502` (2) |
| `pallets/itsdangerous` | 0.37s | **3** | **3** | 0% | 0 | 1 | 1 | 1 | 0 | `secrets.generic-assignment` (1), `cwe-327` (1), `cwe-703` (1) |
| `psf/requests` | 3.25s | **262** | **18** | **-93.1%** | 11 | 120 | 0 | 115 | 16 | `cwe-918` (118), `cwe-400` (115), `cwe-617` (16), `cwe-502` (7), `secrets.private-key` (4), `secrets.generic-assignment` (2) |

## Key Findings & Honest Signal Assessment

1. **`--exclude-tests` cuts real-repo noise dramatically:** Added in `v1.3.0` (`purpleguard scan . --exclude-tests`). On `psf/requests`, findings drop from **262 → 18 (-93.1%)** by skipping `tests/certs/**` private test keys, `tests/test_requests.py` `pickle` round-trip tests, and `tests/test_lowlevel.py` dynamic localhost URLs.
2. **Low-noise on library code (`click`, `itsdangerous`):** `pallets/itsdangerous` produced only **3 findings** in `0.37s` (0 Critical, 1 High); `pallets/click` produced only **2 Critical** findings in `3.47s` (rest are LOW/INFO hygiene rules `cwe-617` and `cwe-703`).
3. **Top real FP/noise drivers to address in future releases:**
   - `sast.cwe-918.ssrf` on HTTP client test suites and internal helper wrappers passing non-request URLs.
   - `sast.cwe-400.http-missing-timeout` inside unit tests calling `requests.get(httpbin)`.
   - `secrets.private-key` / `sast.cwe-502.insecure-deserialization` inside `tests/` fixtures.

## Limits

- Results are raw counts before manual line-by-line triage of all 262 `requests` alerts; treat this as an honest first noise/throughput benchmark on real OSS repos rather than a complete precision/recall dataset.

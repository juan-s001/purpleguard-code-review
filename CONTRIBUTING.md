# Contributing to PurpleGuard

Thanks for contributing! PurpleGuard is built to stay **zero-dependency, local-first, and deterministic** for core scanning.

## Development Setup

Python 3.11+ (CI runs on 3.12; release matrix tests 3.11–3.13). Core scanning and tests use only the Python standard library.

```bash
git clone https://github.com/juan-s001/purpleguard-code-review.git
cd purpleguard-code-review
python3 -m unittest discover -s tests -v
```

Optional tools used in CI:

```bash
python3 -m pip install mypy
mypy purpleguard codereview
```

## Required Checks Before Opening a PR

```bash
python3 -m unittest discover -s tests -q
mypy purpleguard codereview
python3 languages/validate.py
PYTHONPATH=. python3 adapters/smoke_test.py
python3 golden/runner.py validate
python3 golden/tests_negative_controls.py
python3 -m purpleguard scan . --config purpleguard.toml --engines sast,secrets,iac,sca --fail-on high
```

## Guidelines

- **Keep core scanning zero-dependency:** Do not add runtime dependencies to `[project.dependencies]` in `pyproject.toml`. Optional extras belong in `[project.optional-dependencies]`.
- **Table-driven rules:** Prefer adding rules to declarative rule registries (such as `_K8S_LINE_RULES`, `_CFN_LINE_RULES`, and `_CALL_RULES`) rather than expanding monolithic `if`/`elif` chains.
- **No blanket self-scan suppressions:** `tests/test_per_file_ignores_audit.py` pins every entry in `purpleguard.toml`. If you change an exemption, update both the test and [SUPPRESSIONS.md](SUPPRESSIONS.md) with justification.
- **Benchmark honesty:** Always distinguish the built-in synthetic regression suite (208 Juliet-modeled template pairs + 12 CVE-inspired patterns) from real upstream NIST SARD Juliet C/C++ 1.3 results (400 pairs).
- **Security issues:** Never open a public issue for vulnerabilities — follow [SECURITY.md](SECURITY.md).

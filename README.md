# purpleguard-code-review

![purpleguard-code-review hero](docs/images/hero.svg)

**PurpleGuard (code-review)** — Local-first deterministic AppSec (SAST, Secrets, IaC) + thorough, model-agnostic code review in one CLI.

One review standard, one output format, and the model behind it is swappable: Muse, Gemini, Claude, Ergo, Kimi, or any OpenAI-compatible model. The reviewer never knows which model it is talking to. Each model is a thin adapter behind one `complete(prompt, system, max_tokens)` call.

Security comes first: injection, secrets, authorization, memory safety and CWE. Then correctness, performance, maintainability, and missing tests. Every finding has a real `file:line`, an explanation, a concrete fix, and a CWE or OWASP ref when it applies.

## What you get

![how code-review works](docs/images/architecture.svg)

A report with an intent summary, a verdict with its rule trace, findings, dimension status for all D1-D14, a not-reviewed list, and a config hash. The verdict is computed by a deterministic rule, not by free-form judgment.

The bundle in `standard/`, `protocol/`, `schemas/`, `prompts/` and `profiles/` carries the review standard: principles P1-P15 and A1-A6, dimensions D1-D14, the severity scale, verdict precedence, the 7-stage protocol with a verification gate, the FR-11 escalation areas, and JSON Schemas for findings, reports and config.

The core engine in `codereview/` computes the verdict, fingerprints findings so they survive line shifts, redacts secrets, and reports prompt-injection attempts as Blocker/D5 findings without ever following them. It renders JSON (canonical), Markdown and SARIF from the same findings.

Config layers in order: builtin, org, repo `.codereview/config.yml`, flags. A suppression needs a reason and an expiry date. Suppressions for security, data loss or correctness are rejected at load.

No keys are stored anywhere in this repo. Keys are read from environment variables (see `.env.example`).

## Built-in Security Gate (PurpleGuard)

![purpleguard-code-review architecture](docs/images/purpleguard-architecture.svg)

**PurpleGuard** is embedded directly in this repository (`purpleguard/`), providing deterministic, local-first security scanning with zero LLM guesswork and zero cloud upload:

- **SAST (`ready`)**: **C/C++ AST & memory-safety taint engine** (CWE-190/122 integer overflow → alloc/copy, CWE-787/121 bounded buffer writes & off-by-one loops, CWE-416/415 UAF & double-free, CWE-404/401/775 early-return resource leaks, CWE-134/242/676 format strings & unchecked `scanf`, with SARIF 2.1.0 `codeFlows`), plus 41+ corpus-verified rules across **Python** (AST + bounded inter-procedural taint), **JavaScript/TypeScript**, **Go**, **Java**, and Semgrep-style `[[sast.custom_rules]]` in `purpleguard.toml`.
- **Secrets (`ready`)**: Expanded provider + high-entropy credential detection (AWS, GitHub, Stripe, OpenAI, Anthropic, PyPI, npm, SendGrid, Slack, PEM keys, DB URIs), Gitleaks-style `[[secrets.custom_rules]]`, **Git history scanning (`--git-history`)**, strict redaction everywhere, and `rotate-first` guidance.
- **IaC (`ready`)**: Terraform (including cross-resource S3 graph checks), Dockerfile, Kubernetes Pod Security Standards & RBAC, and CloudFormation misconfiguration checks.
- **SCA (`ready`)**: Lockfile dependency parsing (`requirements.txt`, `poetry.lock`, `package-lock.json`, `go.mod`/`go.sum`, `Cargo.lock`), offline OSV advisory matching (no auto-bump), **static import reachability prioritization**, and local **CycloneDX 1.5 / SPDX 2.3 SBOM** generation.
- **DAST (`ready`)**: Safe, non-destructive runtime probes (security headers, cookie flags, CORS, `.env`/`.git/HEAD` exposures, `TRACE`, GraphQL introspection, PII/stack-trace leakage, benign canary reflection) + code-to-API route discovery; **localhost-only by default** with request budgets, and a DAST miss never deletes a SAST finding.
- **Pentest (`ready`)**: Assisted human-in-the-loop workflow requiring an **HMAC-SHA256 signed scope file** (`sign-scope`), OWASP WSTG engagement `plan`, manual finding `record` ledger (correlates with SAST/DAST into `confirmed`), and scoped non-destructive `retest` (`verified-fixed` vs `still-open`).
- **IAST (`ready`)**: Test-only runtime instrumentation (`IASTSession` via stdlib `sys.addaudithook`) that maps live runtime sinks back to `(file, line, symbol)` and correlates with SAST into `confirmed` findings; **strictly blocked in production** via explicit opt-in and production-environment refusal checks.
- **Cross-Engine Correlation & SARIF Import**: Corroborating findings—including external SARIF 2.1.0 imports (`--import-sarif` from Semgrep, Gitleaks, Checkov, or Trivy)—merge into one `confirmed` finding ranked by `severity × confidence` under one baseline and one CI gate.

```bash
# Run deterministic local security scan (no API key required)
python -m codereview security-scan path/to/repo
python -m codereview security-scan path/to/repo --diff main --config purpleguard.toml
python -m purpleguard scan path/to/repo --format sarif -o results.sarif

# Generate a local CycloneDX or SPDX SBOM
python -m codereview security-sbom path/to/repo --format cyclonedx -o sbom.json

# List all 7 PurpleGuard engines and status
python -m codereview security-engines

# Combine PurpleGuard deterministic D5 security findings with a model code review
python -m codereview review path/to/file.py --model claude --purpleguard
```

Full PurpleGuard architecture and requirements live in [docs/purpleguard/DESIGN.md](docs/purpleguard/DESIGN.md) and [docs/purpleguard/REQUIREMENTS.md](docs/purpleguard/REQUIREMENTS.md).

### C/C++ Memory-Safety Benchmark (NIST Juliet + Real CVEs)

Reproducible via `python3 benchmarks/cpp/eval_cpp.py` — full breakdown and honest failure-mode notes in [benchmarks/cpp/RESULTS.md](benchmarks/cpp/RESULTS.md):

| Suite | Pairs | Recall (TPR) | FPR (Patched) | Precision | F1 | Throughput |
|---|---:|---:|---:|---:|---:|---:|
| **NIST Juliet C/C++** (8 CWEs) | 208 | **1.000** | **0.000** | **1.000** | **1.000** | 2,852 files/sec |
| **Real-World CVEs** (curl, OpenSSL, zlib, libpng, SQLite, sudo, OpenSSH, glibc, nginx, Expat, libxml2) | 12 | **0.917** | **0.000** | **1.000** | **0.957** | 0.33 ms/file |

### Turnkey Zero-API-Key CI Gates

**GitLab CI (5-line copy-paste MR gate, uploads `artifacts:reports:sast`):**
```yaml
include:
  - remote: "https://raw.githubusercontent.com/juan-s001/purpleguard-code-review/main/templates/gitlab/purpleguard-sast.gitlab-ci.yml"
```

**GitHub Actions (composite action + SARIF Code Scanning upload):**
```yaml
- uses: juan-s001/purpleguard-code-review@main
  with:
    diff-base: origin/main
    fail-on: high
```

## Quickstart

```bash
cd purpleguard-code-review
# Ergo only: pip install boto3   (other models need nothing, stdlib only)
cp .env.example .env   # fill in ONLY the key(s) you use; .env is gitignored

# See what's available (works with no keys set)
python -m codereview list-models

# Inspect the prompt without spending tokens or needing a key
python -m codereview review tests/fixtures/vulnerable_sample.py --model claude --dry-run

# Live review (Ergo is the default)
python -m codereview review path/to/file.py --model ergo
python -m codereview review path/to/dir --model claude --format json --out review.json
python -m codereview review diff --model gemini            # unstaged git diff
python -m codereview review diff:main --model kimi          # git diff main...HEAD
```

`--help` works on every command: `python -m codereview review --help`.

```bash
python -m codereview review path/to/file.py --model ergo --format json   # canonical report
python -m codereview review path/to/file.py --model claude --format sarif
python -m codereview review path/to/file.py --self-check                  # FR-14 author mode
python -m codereview self-check path/to/file.py
python -m codereview review path/to/file.py --signals checks.json --strictness standard
```

The CLI and `protocol.run_review` share one review path: the same stage-5 verification gate, the same context gathering, and the same incremental `--previous` filter.

## Models

| Model | Env var | Default model | Notes |
|---|---|---|---|
| Muse | `MUSE_API_KEY`, `MUSE_BASE_URL` | `muse-spark` | OpenAI-compatible. Set `MUSE_BASE_URL` to your endpoint; override model with `MUSE_MODEL`. |
| Gemini | `GEMINI_API_KEY` (or `GOOGLE_API_KEY`) | `gemini-2.5-pro` | Google GenAI REST. Override: `GEMINI_MODEL`. |
| Claude | `ANTHROPIC_API_KEY` | `claude-sonnet-4-5` | Anthropic Messages API. Max strength: `ANTHROPIC_MODEL=claude-opus-4-5`. |
| Ergo | `AWS_BEARER_TOKEN_BEDROCK` | `global.amazon.ergo-1.0` | Bedrock Converse, region `us-west-2`. Needs `boto3`. Ergo always reasons, output floor is 8192 tokens. |
| Kimi | `MOONSHOT_API_KEY` | `kimi-k2` | Moonshot, `https://api.moonshot.ai/v1`. Override: `MOONSHOT_MODEL`. |
| Generic | `OPENAI_COMPATIBLE_API_KEY`, `OPENAI_COMPATIBLE_BASE_URL`, `OPENAI_COMPATIBLE_MODEL` | `gpt-4o` | Any OpenAI-compatible vendor. |

Missing key? The CLI tells you exactly which var to set and exits code 1 (tool error), no traceback.

## Cost

Ergo on Bedrock global profile: $1 / $3 per million input / output tokens (cache reads $0.03/M). A typical single-file review is a few thousand input tokens plus 2-4k output, roughly a cent. A large diff review stays well under $0.10.

## Add a new model in under 10 lines

For any OpenAI-compatible API, add an entry to `codereview.yaml`, no code change:

```yaml
models:
  - name: deepseek
    provider: openai-compatible
    model: deepseek-chat
    base_url: https://api.deepseek.com/v1
    api_key_env: DEEPSEEK_API_KEY
```

Then: `DEEPSEEK_API_KEY=... python -m codereview review app.py --model deepseek`

A non-OpenAI-compatible model needs one thin adapter in `codereview/providers/` implementing `complete()` (about 40 lines; see `claude.py` as the template) plus one line in `config.py`.

## Two-axis mode (optional)

Standards vs Spec, reported separately and never merged, because a change can pass one and fail the other.

```bash
python -m codereview review diff:main --model claude --mode two-axis \
  --spec docs/spec.md --standards CONTRIBUTING.md CODING_STANDARDS.md
```

Without `--spec`, the Spec axis reports "no spec available" instead of inventing one.

## Output format

Markdown by default (`--format json` for machine use). Each finding: severity, `file:line`, title, explanation, concrete fix, CWE/OWASP ref when security. Line numbers are validated against the real input. A cited line past end-of-file is flagged `[line unverified]` rather than silently trusted. See `examples/example-output.md` for a sample (produced by the test fake provider, not a live model call).

## How a review is decided

Computed by a deterministic rule in `codereview/verdict.py` (full text: `standard/verdict.md`). First rule that matches wins:

1. REQUEST_CHANGES: any open Blocker, or any open Major in strict or standard profiles.
2. INCONCLUSIVE: coverage below the profile minimum (0.7 strict/standard, 0.5 lenient), or unreadable config (fail closed).
3. NEEDS_HUMAN: no blocking findings, but the change touches an escalation area (FR-11, see below).
4. APPROVE_WITH_COMMENTS: only non-blocking findings remain.
5. APPROVE: no findings above praise.

One judgment call: in the lenient profile an open Major does not block, so a lone open Major in lenient yields APPROVE_WITH_COMMENTS, not APPROVE. The literal rule-4 list (Minor/Nit/Question) would leave that case unhandled; the intended reading is "any open non-blocking finding", and a Major in lenient is non-blocking by rule 1.

## Escalation areas (FR-11)

Changed paths are scanned against `protocol/escalation.yaml` (`codereview/protocol.py::scan_escalation`, wired into the review path) plus any `escalate.add` paths from the review config. A change touching an escalation area with no blocking findings yields NEEDS_HUMAN. Areas: authentication, authorization, cryptography, payments, data migrations, new dependencies, infrastructure permissions, concurrency primitives.

## Exit codes

| Code | Meaning |
|---|---|
| 0 | APPROVE / APPROVE_WITH_COMMENTS |
| 10 | REQUEST_CHANGES |
| 11 | NEEDS_HUMAN |
| 12 | INCONCLUSIVE (unreadable config, fail closed) |
| 1 | Tool error: missing file, unknown model, missing credential, provider error |
| 2 | Pure CLI usage error (bad flags, missing args, argparse's own exit) |

## Golden suite (FR-15)

26 cases (GC-01 to GC-26) measuring recall, precision, severity accuracy, verdict accuracy, evidence validity, schema validity and comment quality. See `golden/README.md` for the scoring rubric.

```bash
python -m codereview golden validate                       # manifests only
python -m codereview golden run --mock [--case GC-01] [--repeat 3] [--out report.json]
python -m codereview golden run --model ergo [--repeat 3]  # live; needs keys
python -m codereview golden run --live-matrix --models ergo,claude,gemini  # live, 3 or more families
```

The live-matrix runner runs GC-01 to GC-26 three times per model and computes cross-family verdict agreement. It skips models without keys and never fakes a result. See `golden/LIVE_RUNBOOK.md`. A full 5-model matrix costs about $10.

**Mock vs. live:** `--mock` uses a deterministic rule-based fake reviewer with canned reference comments. A green mock run verifies the harness and scoring logic (manifest loading, detectors, and negative controls), not live model quality. Cross-model verdict agreement (at least 85% across 3+ model families) requires a live matrix run with real keys.

## Tested on real code

11 reviews across `101-ai`, `code-review`, and `Doorkeeper`. Mock precision was 60.9% overall and 100% for Blockers; the verification gate caught 14 of 14 planted bad findings, yielding 9 fixes with regression tests. See `docs/DOGFOOD.md`.

CI is advisory only: GitHub and GitLab workflows for this repo, failing on exit 10/11/12/1, no auto-merge. See `docs/PILOT.md`.

## Tests

Stdlib `unittest` only, no pytest needed:

```bash
python3 -m unittest discover -s tests -v
```

175 tests, all passing: verdict, fingerprint, secrets, injection, suppressions, chunking, SARIF, schema, prompt builder, output parser, reviewer end-to-end against an intentionally vulnerable fixture (`tests/fixtures/vulnerable_sample.py`: SQL injection and hardcoded secret) using a fake provider, input loading, CLI behavior (help, exit-code mapping, dry-run), the integration checks (exit codes, golden CLI wiring, escalation scan, lenient-Major verdict, finding defaults), the `codereview-ci` wrapper, plus the PurpleGuard test suites (C/C++ AST memory-safety & taint engine + SARIF `codeFlows`, 208-pair Juliet + 12-CVE benchmark harness, 1.000 precision/recall across all 41 SAST rules & Phase 1.5 bounded taint, declarative custom rules, `purpleguard.toml` config & `--diff` mode, Secrets git history & redaction, IaC Terraform graph & K8s PSS rules, Phase 2 SCA reachability + CycloneDX/SPDX SBOM, Phase 3 localhost-safe DAST & Assisted Pentest lifecycle, Phase 4 test-only IAST runtime sensor, GitLab SAST v15 reporter & `ci-comment` PR/MR publisher, external SARIF import correlation, guardrails, and bridge integration).

Other validators (all stdlib, all green):

```bash
python3 languages/validate.py    # 95 rules across 13 packs, OK
python3 adapters/smoke_test.py   # 7 tests, OK
python3 golden/runner.py validate  # 26 cases, OK
python3 golden/tests_negative_controls.py  # 11 bad reviews must fail, OK
```

## Layout

```
codereview/                   core engine
  __init__.py  __main__.py    package entry; `python -m codereview`
  cli.py                      review / security-scan / security-engines / list-models / self-check / golden
  purpleguard_bridge.py       deterministic PurpleGuard-to-codereview D5 finding bridge
  config.py                   model registry + layered review config (IR-C1..C4)
  inputs.py                   file / directory / git diff loading
  reviewer.py                 prompt, parser, line validation, Reviewer
  findings.py                 finding contract, fingerprint, validate, dedupe/rank
  verdict.py                  deterministic verdict rule + exit codes (FR-9)
  protocol.py                 7-stage protocol, verify gate, escalation scan (FR-11)
  render.py                   JSON (canonical) / Markdown / SARIF
  security.py                 secret redaction, prompt-injection detection (NFR-1/2)
  signals.py                  linter/CI/scanner ingest, duplicate filtering (FR-4)
  providers/                  Muse, Gemini, Claude, Ergo, Kimi, generic
purpleguard/                  deterministic AppSec CLI & engines
  models.py  correlation.py   unified finding model (severity x confidence) + cross-engine correlation
  guardrails.py  gate.py      secret redaction, localhost DAST, non-prod IAST, signed Pentest scope, CI gate
  baseline.py  reporters.py   unified baseline with expiration + Terminal / JSON / SARIF / Markdown
  engines/                    7/7 ready: SAST (41 rules + taint), Secrets, IaC, SCA + SBOM, DAST, Pentest, IAST
standard/                     the portable standard: principles P1-P15 + A1-A6,
                              dimensions D1-D14, severity scale, verdict rules
protocol/                     pipeline.md (7 stages), escalation.yaml (FR-11 areas)
schemas/                      finding / report / config JSON Schemas
prompts/                      intake, intent, gather, dimension passes, verify,
                              consolidate, verdict prompt fragments
profiles/                     per-model profiles (muse, gemini, claude, ergo, kimi)
tests/                        unittest suite + vulnerable fixture
golden/                       26-case golden suite (FR-15) + runner + manifests
languages/                    13 language packs, 95 rules (LP-1..LP-8)
adapters/                     MCP server, agent skill, prompt bundle, CI, CLI wrapper
docs/                         TRACEABILITY.md + purpleguard/ (DESIGN.md, REQUIREMENTS.md)
codereview.yaml               optional model additions
CHANGELOG.md                  version history
.env.example                  placeholder env var names only
```

## Add a language pack, a rule, or a model

To add a rule, copy `languages/_template/rules/_example.md`, add the id to the pack's `pack.yaml` (and `severity_floor` for security rules), run `python3 languages/validate.py`. Full guide: `languages/README.md`.

To add a pack, copy `languages/_template/`, fill in `pack.yaml` and at least 5 rules, run the validator, add golden coverage before release.

To add a model, see "Add a new model in under 10 lines" above (`codereview.yaml` for OpenAI-compatible APIs, or one thin adapter in `codereview/providers/`).

## Known issue

When every file is excluded, the CLI falls back to sending excluded paths to the model (IR-C4). That needs a fail-closed decision.

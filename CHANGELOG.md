# Changelog — purpleguard-code-review

All notable changes. Versions follow semver for the unified `purpleguard`
distribution (`purpleguard/` + `codereview/`); language packs are versioned
independently (see `languages/<pack>/CHANGELOG.md`).

## 1.3.2 — 2027-01-01 — Stabilize Boolean SQLi Probe Against Noisy Routes

- **Fixed flaky boolean SQLi false positive on noisy routes:** Replaced single-shot `(status, len(body))` comparison in `purpleguard/engines/dast.py` with digit/timestamp-normalized body signatures plus a 2nd confirmation round (triggered only when the 1st round diverges, so clean routes incur zero extra requests).
- **Regression test:** Added `test_noisy_route_produces_zero_boolean_sqli_fps` in `tests/test_dast_boolean_sqli.py` covering varying timestamps and the adversarial `42/87/9` digit-length sequence.

## 1.3.1 — 2027-01-01 — CLI `--help` Fix, DAST Query Params & Escaping Proof, Honest README Headline

- **Fixed `purpleguard --help` crash:** Escaped `100% offline` → `100%% offline` in `osv-sync` help text (`purpleguard/cli.py`); added regression test in `tests/test_exit_codes.py`.
- **DAST real query parameter discovery:** `discover_api_routes()` now extracts real query parameter names from Python (`request.args`/`GET`/`query_params`/`Query`), JS/TS (`req.query.*`), and Go (`Query().Get(...)`) route handlers instead of always probing `q`.
- **DAST escaping verification:** `dast.reflected-input-html` (`HIGH`) now sends a follow-up benign `<canary>` probe and only fires when angle brackets are reflected unescaped (zero false `HIGH`s on HTML-escaped output).
- **README Juliet headline:** Switched the headline row to the verified live CI numbers (`0.625` recall / `0.062` FPR / `0.909` precision / `0.741` F1), explicitly listing weak CWEs (`CWE-121` `0.160`, `CWE-122` `0.060`) and moving the earlier local `0.760` run to historical context.

## 1.3.0 — 2026-12-31 — `--exclude-tests`, Inter-Procedural C/C++ Format Summaries & Cross-Platform CI

- **First-run noise reduction (`--exclude-tests`):** Added `--exclude-tests` to `purpleguard scan` (skips `tests/`, `test/`, `__tests__/`, `spec/`, `test_*`, `*_test.*`). Measured on `psf/requests`: **262 → 18 findings (-93.1%)** (see `benchmarks/python/FP_STUDY.md`).
- **Upstream NIST Juliet 1.3 leap (`+0.045` F1, `+27` TPs):** Expanded format sinks (`SNPRINTF`, `_snprintf`, `vsnprintf`, `_vsnprintf`, wide-char `*wprintf`) and added per-file inter-procedural `_discover_const_str_params()` summary pass in `cpp_ast.py`. **`CWE-134` recall `0.400 → 0.940`** (**`0.500 → 0.825` F1**); overall live CI **`0.625` recall / `0.909` precision / `0.062` FPR / `0.741` F1** (tightened floors locked in `check_juliet_floors.py`).
- **Cross-platform CI:** Added `macos-latest` and `windows-latest` unittest matrix job to `.github/workflows/purpleguard-ci.yml`.

## 1.2.0 — 2026-12-31 — Offline SCA Upgrade, Live Juliet CI, DAST/Correlation Hardening & Onboarding

- **SCA v1.2 (100% offline):** Stdlib PEP 440 + Go semver comparator, ranged/marker `requirements.txt` parsing, snapshot `generated_at` freshness metadata with >30-day staleness warnings, and automated weekly PR refresh workflow (`.github/workflows/osv-snapshot.yml`).
- **Live upstream Juliet 400-pair CI (`juliet-ci`):** Sparse-clones `arichardson/juliet-test-suite-c`, enforces per-CWE floors via `benchmarks/cpp/check_juliet_floors.py`, and uploads `juliet-results.json`. Added `realloc` pointer-alias tracking in `cpp_ast.py`, eliminating **7/7 `CWE-401` false positives** (`0.140 → 0.000` FPR; overall precision **`0.899 → 0.925`**, overall FPR **`0.062 → 0.045`**, F1 **`0.688 → 0.696`**).
- **Onboarding & DX:** Added `purpleguard init`, `.pre-commit-hooks.yaml`, `pipx install purpleguard` quickstart, and CI test-count floor (`>= 214`).
- **Runtime & correlation proof:** Added `tests/test_iast_e2e.py` (real `IASTSession` stack-frame attribution + `SAST` → `CONFIRMED`), DAST per-run random canary + boolean differential GET SQLi probe, and correlation endpoint normalization + `authz`/`csrf`/`open-redirect` CWE families.
- **Python OSS noise study:** Added reproducible `benchmarks/python/eval_python_fp.py` and executed baseline across `pallets/click`, `pallets/itsdangerous`, and `psf/requests` (`benchmarks/python/FP_STUDY.md`).

## 1.1.1 — 2026-12-31 — Release Polish, Explicit Suppressions & Post-Publish PyPI Check

- **PyPI README refresh:** Re-published after updating `README.md` to lead with `pip install purpleguard` and the PyPI version badge.
- **No blanket self-scan ignores:** Replaced `"tests/fixtures/**" = ["*"]` in `purpleguard.toml` with the 9 exact rule IDs triggered by test fixtures, enforced by `tests/test_per_file_ignores_audit.py`.
- **Release & contract guardrails:** Added `tests/test_version_sync.py` (`VERSION`, `pyproject.toml`, `purpleguard.__version__`, `CHANGELOG.md`), `tests/test_exit_codes.py` (`0`/`1`/`2`/`3` contract), `ADR-006` (single distribution & Python 3.11–3.13 / mypy 3.12 matrix), and post-publish `verify-pypi-install` job in `.github/workflows/publish.yml`.
- **Honest docs:** Fixed the stale 6-advisory SCA note in `README.md`, clarified DAST (`ready (GET probes)`) and IAST (`ready (test-only)`), and corrected the `1.1.0` release date to `2026-12-31`.

## 1.1.0 — 2026-12-31 — PurpleGuard 7-Engine AppSec + PyPI Packaging (`purpleguard`)

### PurpleGuard Deterministic Security Suite
- **All 7 engines `[ready]`**: SAST (C/C++ AST + Python AST & inter-procedural taint + JS/TS/Go/Java multi-line taint & optional Tree-sitter), Secrets (providers, Google `AIza`, JWT, 40-char AWS secret, `--git-history`, strict redaction), IaC (Terraform graph, RDS/IAM, Dockerfile, Kubernetes PSS + `hostPath`/`docker.sock`/`:latest`/flow-style YAML/`cluster-admin`, CloudFormation), SCA (offline OSV ranges + `affected[].versions`, static import reachability, CycloneDX 1.5 & SPDX 2.3 SBOM, opt-in `purpleguard osv-sync`), localhost-safe DAST, test-only IAST (`sys.addaudithook`), and Assisted Pentest (asymmetric `SSH-ED25519` or `HMAC-SHA256` signed scope capped at 1–168h, OWASP WSTG plan, manual ledger, scoped retest).
- **Real Upstream NIST Juliet C/C++ 1.3 Benchmark**: Evaluated on 400 real single-file pairs (800 files across 8 CWEs) — `0.760` recall, `0.869` precision, `0.115` FPR, **`0.811` F1** (`1.000` recall on `CWE-190`, `CWE-415`, `CWE-416`).
- **Turnkey CI Gates**: SARIF 2.1.0 with multi-step `codeFlows`, GitLab SAST v15.0.7 reporter, `purpleguard ci-comment` inline MR/PR publisher, composite GitHub Action (`action.yml`), and reusable GitLab CI template (`templates/gitlab/purpleguard-sast.gitlab-ci.yml`).
- **PyPI Packaging (`purpleguard`)**: Renamed distribution package to `purpleguard` (shipping both `purpleguard` and `codereview` CLIs), namespaced bundled assets under `codereview._bundle.*`, and added tag-triggered PyPI Trusted Publishing workflow (`.github/workflows/publish.yml`).

### Earlier `codereview` 1.1.0 core highlights (2026-12-04)

### Unified verdict path (FR-7, FR-10)

- **One shared verification gate**: `Reviewer.review` (CLI path) now
  runs the same `protocol.verify_findings` stage-5 gate as
  `protocol.run_review` — evidence re-checked verbatim, plausible-but-
  unproven downgraded to Question, max 2 context loops, plus a new
  cited-line-exists check (a finding citing a line past end-of-file is
  downgraded). The model output contract now requires a verbatim
  `evidence` field (`codereview/reviewer.py::build_review_prompt`).
- **One shared incremental re-review**: `protocol.filter_previous_findings`
  (stable-fingerprint match) is called by both paths; the CLI gains
  `--previous <report.json>` (`codereview/cli.py`). System findings (a
  live injection, missing intent) are appended after the filter and are
  never hidden by it.
- **Tests proving CLI == protocol**: `tests/test_traceability_fixes.py`
  (`TestSharedGateParity`) — same findings in → same verdict and same
  fingerprint set out, in both paths, including on re-review.

### Context, packs, frameworks (FR-3, LP-4/5/6)

- **FR-3**: `protocol.gather_context` now actually fetches, read-only,
  callers/callees and tests for changed symbols from the reviewed files
  and the repo tree, resolves local imports/config, and records what
  was fetched vs what was a gap (with reason) in `not_reviewed`.
- **LP-5**: new `codereview/packs.py::discover_packs` loads builtin <
  org (`org_packs_path` config key / `$CODEREVIEW_ORG_PACKS` /
  `~/.config/codereview/packs/`) < repo (`.codereview/packs/`) layers.
  Later layers extend earlier ones; a severity lowering needs a written
  `justification:` and is rejected (logged) for security/data-loss
  rules and for unjustified lowerings. Report `versions` now includes
  `packs`.
- **LP-6**: `codereview/packs.py::detect_frameworks` (imports/manifests)
  and `filter_framework_findings` enforce `applies_to` mechanically in
  both paths; the prompt lists only rules for detected frameworks.
- **LP-4**: unmatched languages are named with file lists in
  `not_reviewed` in both paths ("no pack matched for *.zig — core
  standard only: main.zig").

### Coverage / escalation precedence (item 6)

- Coverage is now one shared helper (`protocol.coverage_for`): the
  fraction of *applicable* context-priority items gathered, less 0.1
  per hard shortfall (excluded file, failed chunk, truncated input).
  `standard/verdict.md` documents the rule explicitly: **rule 2
  (INCONCLUSIVE) governs over rule 3 (NEEDS_HUMAN)** — an escalation
  area touched with coverage below the profile minimum yields
  INCONCLUSIVE in both paths; at/above the minimum it yields
  NEEDS_HUMAN. The old `1.0 − 0.1 × len(not_reviewed)` formula counted
  every context gap and drove ordinary protocol reviews to 0.6.

### NFR verification (NFR-4–NFR-10, NFR-12, NFR-13)

- True definitions taken from the source Requirements PDF (now at
  `~/workspace/user/files/Code_Review_Feature_Requirements.pdf`) and
  verified with evidence in `tests/test_traceability_fixes.py::TestNFR`:
  NFR-4 egress audit (exactly 3 `urlopen` sites, all in provider
  `complete()` to configured model endpoints; excluded paths never
  sent), NFR-5 repeat mock runs agree (3/3, both paths), NFR-6 400-line
  mock review ~0.011–0.024 s (limit 300 s), NFR-7 token budget
  (truncation + `max_tokens` + usage reported), NFR-8 fault injection
  (failed chunk loses nothing from the surviving chunk), NFR-9 rule
  change without a code release, NFR-10 custom rule added/tested in
  seconds, NFR-12 plain-text legibility (no ANSI; JSON/Markdown/SARIF),
  NFR-13 source citations (≥21 `Source:` lines). Scoping limits are
  recorded per row in `docs/TRACEABILITY.md` (live-model latency,
  live-model repeat agreement, and runtime packet capture are
  unmeasured — no live keys).
- **Source-doc corrections**: verifying against the PDFs showed the
  in-repo FR-12, FR-13 and LP-7 rows were mislabelled; they now carry
  the true definitions (FR-12 praise, FR-13 limits/not-reviewed, LP-7
  v1 pack list).

### ⚠️ Verdict-behaviour changes (flagged for the coordinator)

These change what verdict a review can produce; the verdict *rules*
(`compute_verdict`) are untouched, but the inputs to them changed:

1. **CLI-path findings are now gated (FR-7).** A CLI finding whose
   evidence is not verbatim in the code, or whose cited line does not
   exist, is downgraded to Question instead of keeping its
   model-assigned severity. A CLI review that previously returned
   REQUEST_CHANGES on a Blocker/Major with invented evidence now
   returns APPROVE_WITH_COMMENTS (or APPROVE). This is the documented
   FR-7 behaviour the protocol path already had; the CLI now matches
   it. The prompt now asks the model for a verbatim `evidence` field,
   so well-formed model output should verify and keep its severity.
2. **Coverage input changed (item 6).** Protocol-path reviews that
   previously scored coverage 0.6 from context gaps alone now score
   from actually-gathered context, so ordinary reviews with fetchable
   context move from INCONCLUSIVE to NEEDS_HUMAN / APPROVE_WITH_
   COMMENTS. Conversely, a review with a genuine unfetchable-context
   gap can still score below the minimum and yield INCONCLUSIVE even
   when an escalation area is touched (rule 2 governs — see above).
3. **No severity or verdict-rule change.** No rule's severity, no
   precedence order, and no exit code changed. Per the pack-versioning
   rule (major = severity/verdict change), this is a bug-fix alignment
   to the documented standard, not a major bump — but the coordinator
   should confirm before release, given (1) and (2) above.

### Tests

- `python3 -m unittest discover -s tests` — **130 tests, OK**
  (82 pre-existing + 34 in `tests/test_traceability_fixes.py` + 14
  dogfood tests, Dec 4, 2026).
- `python3 languages/validate.py` — 95 rules across 13 packs, OK.
- `python3 -m codereview golden run --mock` — **26/26 passed**.

### Dogfood (Dec 4, 2026) — Step 2, mock model (no live keys)

Full report: `docs/DOGFOOD.md` (per-target reports in
`docs/dogfood/reports/`). 11 reviews across 101-ai, code-review
itself, and Doorkeeper integrations.
Precision of the mock run through the pipeline: **60.9% true
overall (28/46), 100% for Blockers (3/3)**; the stage-5 gate
downgraded **14/14** planted bad findings (invented evidence,
past-EOF line, duplicates). Live-model quality is still unproven.

Fixes from the dogfood (no severity / verdict-precedence / exit-code
change): injection patterns tightened ("approve" needs a review
target; "system prompt" needs a verb — both had flagged clean
files as injection Blockers); escalation matching is
word-boundary-aware (`*lock*` no longer matches `block`);
no-root context gathering uses tokenize and counts imported names
as defined (was coverage 0.67 → INCONCLUSIVE on a clean file, now
1.00); CLI path logs the nit cap like the protocol path; self-check
skips `print(` in CLI entry points; finding titles are redacted;
line 0 / negative lines are flagged; the dead verify-loop counter
is gone; `golden/runner.py::derive_verdict` delegates to the core
verdict rule instead of an inline copy.

Deferred, flagged for the coordinator: the CLI path does not chunk
provider calls (FR-2 is a note there, not a behaviour); the
excluded-files fallback in `Reviewer.review` sends excluded paths
to the model when *every* file is excluded (IR-C4, Blocker, needs a
fail-closed decision); injection findings on demo/mock data are
correct-by-design; escalation YAML block-style lists are silently
ignored; `author.py` still touches `**/*auth*`.

### Live-matrix runner + runbook (Step 1, Dec 4, 2026)

- `python -m codereview golden run --live-matrix --models
  ergo,claude,gemini,kimi,muse` runs GC-01–GC-26 3× per model and
  computes per-model gates plus cross-family verdict agreement.
  Models without a key are skipped (never faked); <3 families ran
  exits 2 and the report marks the cross-model gate NOT PROVEN.
  Runbook: `golden/LIVE_RUNBOOK.md`. Skip-mode verified Dec 4:
  all 5 models skipped (no keys in this environment), exit 2,
  report at `golden/reports/live-matrix-2026-12-04-0702.json`. Full
  5-model live matrix ≈ $10 at Dec 4 rates.

### CI pilot (Step 4, Dec 4, 2026)

- `.github/workflows/code-review.yml` and `.gitlab-ci.yml` pilot
  the reviewer on code-review itself: PR/MR triggers, 3-OS matrix,
  cache keyed on change + standard/packs/profile hashes,
  incremental re-review via `--previous`, Markdown PR comment +
  JSON/SARIF/Markdown artifacts (30 days), fails on exit 10/11/12/1.
  Advisory-only: no auto-merge, no auto-approve on escalation.
  Missing model key fails loudly, never silently approves.
  `docs/PILOT.md` documents Doorkeeper enablement and the off switch.

## 1.0.0 — 2026-12-03

First v1 release: thorough, model-agnostic code review with one
prompt, one finding contract, and a deterministic verdict rule.

### Shipped

- **Core engine** (`codereview/`): finding contract with stable
  fingerprints (survive line shifts), deterministic verdict
  (`compute_verdict`, exit codes 0/10/11/12/1), secret redaction,
  prompt-injection findings (reported, never followed), 7-stage
  protocol with verification gate, layered config (builtin < org <
  repo < flags, fail-closed to INCONCLUSIVE), suppressions with
  reason + expiry (security / data-loss / correctness suppressions
  rejected), JSON (canonical) / Markdown / SARIF rendering,
  linter-signal ingest with duplicate filtering, FR-14 author
  self-check, two-axis Standards-vs-Spec mode. Legacy v0.1 API
  preserved (`Reviewer`, `Finding`, `ReviewResult`).
- **Portable bundle**: `VERSION` 1.0.0, `standard/` (principles
  P1–P15 + A1–A6, dimensions D1–D14, severity scale, verdict rules),
  `protocol/` (pipeline, FR-11 escalation areas), `schemas/`
  (finding / report / config), `prompts/`, `profiles/` (muse,
  gemini, claude, ergo, kimi).
- **Models**: Muse, Gemini, Claude, Ergo (Bedrock), Kimi, and any
  OpenAI-compatible model via `codereview.yaml` (config-only add).
- **Language packs** (`languages/`): 13 packs, 95 rules, all
  validated (`python3 languages/validate.py`).
- **Adapters** (`adapters/`): MCP server, agent skill, prompt
  bundle (T0), CI (GitHub Actions + GitLab), CLI wrapper — all thin
  translators delegating to the core; smoke test 7/7.
- **Golden suite** (`golden/`): 26 cases GC-01–GC-26, mock run
  26/26 passed (harness/scoring proof only — see below), 11 negative
  controls behaving as expected.
- **Integration fixes (this release)**: tool errors exit 1 (usage
  errors stay 2, config errors stay 12); `python -m codereview
  golden run|validate` wired to `golden/runner.py`; FR-11 escalation
  scan wired into the review path (`scan_escalation`); lenient-Major
  verdict documented (lone open Major in lenient yields
  APPROVE_WITH_COMMENTS); finding `status` defaults to `"open"` and
  `verified` to `false` in the core validator; `codereview-ci`
  wrapper passes verdict exit codes through (was mapping any CLI
  failure to 1).

### Tests (v1.0.0, all green)

- `python3 -m unittest discover -s tests` — **82 tests, OK**
  (56 from the core build + 26 integration tests).
- `python3 languages/validate.py` — 95 rules across 13 packs, OK.
- `python3 adapters/smoke_test.py` — 7 tests, OK.
- `python3 golden/runner.py validate` — 26 cases, OK.
- `python3 golden/tests_negative_controls.py` — all 11 negative
  controls behave as expected.
- `python3 -m codereview golden run --mock` — **26/26 passed
  (100.0%)**, Blocker recall 100.0%, Trap precision 100.0%, mean
  comment quality 12.0/12.

### Known limitations (honest)

- **Live-model quality is NOT proven.** The golden mock run proves
  the harness and scoring only. No live run has been done in this
  environment (no model keys); cross-model verdict agreement
  (≥85% across ≥3 model families) is **NOT PROVEN**. Live scores
  are also approximate until the reviewer adopts the spec finding
  schema: the golden runner provisionally maps the reviewer's own
  severity scale (Critical/High/Medium/Low/Info) to the spec scale,
  live findings carry no `rule` id, and live evidence checking is
  file + line range only. Do not report mock results as model
  quality.
- **Tiers:** T0 (no tools — change supplied in the prompt) is fully
  working via the CLI and the prompt bundle. T1 (read-only tools)
  and T2 (agentic) exist as documented hooks — the agent skill and
  the MCP server — not as an end-to-end tested harness run.
- **Verification gate / incremental re-review** (FR-7, FR-10) are
  implemented in `codereview/protocol.py::run_review`, but the CLI
  review path (`Reviewer.review`) validates line numbers only and
  has no incremental mode (no `--previous` flag); resolved findings
  are therefore not filtered on CLI re-reviews.
- **Pack discovery layers** (LP-5): only the built-in layer is
  implemented in code; org/repo pack layers are documented in
  `languages/README.md` but not loaded.
- **Framework scoping** (LP-6): `applies_to` is declared in pack
  manifests; the CLI path relies on the model to honour it — no
  mechanical enforcement.
- **Air-gapped use** is supported in principle via local
  OpenAI-compatible models, but has not been end-to-end tested
  here.
- **Judge model** for comment quality is not configured; the golden
  suite's deterministic 12-point rubric is the whole quality score.
- The source Requirements/Design document is not in this repo, so
  `docs/TRACEABILITY.md` marks every ID whose definition could not
  be verified from in-repo references as **Unverified** rather than
  claiming coverage. Do not treat inferred mappings as proof.

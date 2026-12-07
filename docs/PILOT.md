# Pilot: code review as CI, advisory-only

Status: **pilot, this repo only** (code-review itself — the safest
place to shake it out; no external repo, no external push). v1.0.0
core engine, unified verdict/verification path (116 tests OK, mock
golden 26/26).

## What the pilot is

One workflow, two platforms, same behaviour:

| | GitHub | GitLab |
|---|---|---|
| File | `.github/workflows/code-review.yml` | `.gitlab-ci.yml` (repo root) |
| Trigger | `pull_request`: opened, synchronize, reopened, ready_for_review | MR pipelines (`merge_request_event`) |
| Runner | ubuntu / macOS / Windows matrix (IR-E5) | `linux` / `macos` / `windows` tagged runners |
| Review | `adapters/cli/codereview-ci --model <configured, default ergo> --target "diff:<base>" --out review.json` — headless, no interactive prompts | same, `--target "diff:<MR diff-base SHA>"` |
| Incremental | previous run's `review.json` restored from cache and passed as `--previous` (FR-10): findings already resolved are never repeated | same, via the job cache |
| Comment | rendered `review.md` posted as a PR comment (Linux job only) | rendered `review.md` posted as an MR discussion (Linux job only) |
| Artifacts | `review.json` (canonical), `review.sarif`, `review.md` — 30 days | same, 30 days (`sast: review.sarif` attached where supported) |
| Cache key | head SHA + hash of `VERSION`, `codereview.yaml`, `.codereview/config.yml`, `standard/**`, `languages/**`, `profiles/**`, `adapters/**` + profile + model | MR source branch + content hash of the same files + profile + model (see note below) |
| Fails the check on | exit 10 REQUEST_CHANGES, 11 NEEDS_HUMAN, 12 INCONCLUSIVE, 1 tool error | same |

Design source: `adapters/ci/github-action.yml` and
`adapters/ci/gitlab-ci.yml` (the templates) plus `adapters/ci/README.md`.
Two deliberate deviations from the templates, both fixed in the pilot
files — do not "fix" them back without reading this:

1. **GitHub exit-code capture.** The template ran the review as a bare
   command and then read `$?`; GitHub's `bash -e` aborts the step on a
   non-zero exit before the `echo` runs, so the verdict code was lost
   and the fail steps never fired. The pilot captures it with
   `... || EXIT_CODE=$?`.
2. **GitLab cache key.** The template keyed the cache on the commit
   SHA, which means every new commit misses and the previous report is
   never restored — the FR-10 `--previous` wiring would be dead. The
   pilot keys on the MR source branch + content hashes, so the previous
   report survives across commits on the same MR. Every MR update
   still re-runs the review; the cache exists to carry the previous
   report forward, not to skip runs.
3. **NEEDS_HUMAN (11) fails the check on GitHub too.** The template's
   GitHub file only failed on 10/1/12 while its README said 11 also
   fails. The pilot fails on 11 on both platforms.

## What the pilot will do

- Review every PR/MR diff against the v1.0.0 standard (security first,
  then correctness, performance, maintainability, tests).
- Post the Markdown report as a PR/MR comment and attach the three
  artifacts for 30 days.
- Fail the check on REQUEST_CHANGES, NEEDS_HUMAN, INCONCLUSIVE, or a
  tool error — so a red check blocks merge under branch protection,
  and a human has to look.
- Re-run on every new push, carrying the previous report forward so
  resolved findings are not repeated (FR-10). The review itself always
  covers the full PR diff; "incremental" is the previous-report filter,
  not a delta-only diff.
- Fail loudly with a clear message if the model key secret is not set
  — after running a documented dry-run check (prompt builds, no key,
  no tokens). It never silently approves.

## What the pilot will NOT do

- **Never auto-merge.** There is no merge step, no `gh pr merge`, no
  merge API call anywhere in either file.
- **Never auto-approve, especially on escalation areas.** A change
  touching an FR-11 escalation area (auth, authz, crypto, payments,
  data migrations, new dependencies, infra permissions, concurrency
  primitives) yields NEEDS_HUMAN, which **fails the check**. A human
  must review before merge; the workflow cannot clear it.
- **Never execute changed code.** The review only reads the diff.
- **Never store a key in the repo.** Model keys come from the
  platform secret store only (GitHub Secrets / masked GitLab CI/CD
  variables). The workflow files contain no keys.
- **Never silently pass on a broken run.** Tool error (1) and
  INCONCLUSIVE (12) fail the check; a missing key fails the job.
- **Never review outside PRs/MRs.** No push-to-main trigger, no
  scheduled runs.

Humans own the merge. The check is a vote, not a decision.

## How to read the report

- **PR/MR comment (`review.md`)** — the human report: verdict + rule
  trace, findings ranked by severity with `file:line`, a concrete fix
  and a CWE/OWASP ref where it applies, praise for good work, and a
  "not reviewed" section stating the review's limits.
- **`review.json`** — the canonical report (same findings, machine
  readable). If the comment and the JSON ever disagree, the JSON wins.
- **`review.sarif`** — the same findings for code-scanning dashboards.
- **Verdict → check:** APPROVE / APPROVE_WITH_COMMENTS = green;
  REQUEST_CHANGES / NEEDS_HUMAN / INCONCLUSIVE / tool error = red.
  A red NEEDS_HUMAN means "escalation area — a human must look", not
  "the code is bad".
- **Exit codes** (see README, `standard/verdict.md`): 0 approve /
  approve-with-comments, 10 REQUEST_CHANGES, 11 NEEDS_HUMAN,
  12 INCONCLUSIVE, 1 tool error, 2 CLI usage error.

## How to turn it off

One file removal (GitHub) or one job removal (GitLab). No other
cleanup needed — no keys, branches, or settings are created by the
pilot beyond the secret you set (which you can leave or delete).

```bash
# GitHub: delete the workflow file
git rm .github/workflows/code-review.yml
git commit -m "Disable code-review CI pilot"
git push

# GitLab: delete the job (or the whole file if it holds only this job)
git rm .gitlab-ci.yml
git commit -m "Disable code-review CI pilot"
git push
```

To pause it without deleting: set the repo variable
`CODEREVIEW_MODEL` to an empty value? No — that fails the job by
design. Pause by disabling the workflow in the GitHub UI
(Actions > code-review > Disable workflow) or by commenting out the
`code-review` job in `.gitlab-ci.yml`.

## Enable this on a second repo (Doorkeeper)

Doorkeeper is the planned second repo. Do this after the pilot has run
clean on code-review itself for a few PRs.

1. **Copy the workflow, not the engine.** From this repo, copy
   `.github/workflows/code-review.yml` (and/or `.gitlab-ci.yml`) into
   Doorkeeper. Copy the engine too if Doorkeeper does not already
   vendor it: the whole `codereview/` package plus `standard/`,
   `protocol/`, `schemas/`, `prompts/`, `profiles/`, `languages/`,
   `adapters/`, and `codereview.yaml` — or point the workflow at a
   pinned release/tag of this repo instead of vendoring. Do not copy
   `tests/`, `golden/`, or `docs/` unless you want them.
2. **Set the model key secret.** In Doorkeeper's repo settings, add
   the secret for the model you want (default `ergo` →
   `AWS_BEARER_TOKEN_BEDROCK`; `claude` → `ANTHROPIC_API_KEY`; see
   `adapters/ci/README.md` for the full list). Masked / secret-store
   only — never commit a key.
3. **Pick model + strictness.** Optional repo variables:
   `CODEREVIEW_MODEL` (default `ergo`), `CODEREVIEW_PROFILE`
   (`strict` default, `standard`, `lenient`). Start with the defaults;
   `strict` never switches off security / data-loss / correctness
   blockers.
4. **Add the ignore entries.** Copy the CI-artifact lines from this
   repo's `.gitignore` (`review.json`, `review.sarif`, `review.md`,
   `previous-review.json`, `.codereview-cache/`) into Doorkeeper's
   `.gitignore`.
5. **Optional: repo review config.** Add Doorkeeper's
   `.codereview/config.yml` for its own suppressions (need a reason +
   expiry; security / data-loss / correctness suppressions are
   rejected at load), path exclusions, and `escalate.add` paths.
   Without it, the builtin defaults apply.
6. **Open a test PR.** Any small PR exercises the whole path: check
   run, PR comment, artifacts. Verify the check goes red on a
   deliberately bad change (e.g. a hardcoded secret in a scratch file
   — the reviewer flags it as a Blocker) and green after reverting.
7. **Turn on branch protection** (optional, recommended): require the
   `code-review` check on the default branch. The workflow alone only
   votes; branch protection is what makes a red check block the merge.
8. **Keep it advisory.** Do not add auto-merge, auto-approve, or any
   step that merges on a green check. If Doorkeeper ever needs that,
   that is a separate decision, not part of this pilot.

## Enabling the workflow

Commit the workflow and pilot configuration files:

```bash
git add .github/workflows/code-review.yml .gitlab-ci.yml docs/PILOT.md .gitignore
git commit -m "Add advisory code-review CI workflows"
git push
```

Before pushing, ensure `AWS_BEARER_TOKEN_BEDROCK` (or the API key for whichever `CODEREVIEW_MODEL` is configured) is set in repository secrets, otherwise the first run will fail loudly with a missing-credential error rather than silently approving.

## Validation done locally (Dec 4, 2026, no push)

- YAML syntax: both files parse with `yaml.safe_load` (see validation
  log below in the Step-4 report; re-run with
  `python3 -c "import yaml; yaml.safe_load(open('.github/workflows/code-review.yml')); yaml.safe_load(open('.gitlab-ci.yml')); print('YAML OK')"`).
- CLI exit-code mapping: `--dry-run` exits 0 without a key; a live
  review with no key exits 1 with a clear "set $VAR" message; a bad
  flag exits 2 (argparse). Live verdict codes (0/10/11/12) come from
  `codereview/verdict.py::exit_code_for` and are covered by the
  existing test suite (116 tests OK).
- `--previous` wiring: the CLI flag exists (`codereview/cli.py`,
  FR-10, covered by `TestCliPreviousFlag`); `adapters/cli/codereview-ci`
  forwards unknown flags including `--previous <path>` to the CLI.
  Verified locally by running the wrapper with `--previous` against a
  missing report (warns, continues) and against a real previous
  report (loads, no error).
- Cache key: computed locally from a sample change (head SHA +
  sha256 of `VERSION`, `standard/**`, `languages/**`, `profiles/**`,
  `adapters/**`, config) — same inputs the workflows hash.
- Dry-run of the workflow steps in order: checkout → Python →
  boto3 (ergo) → key check → dry-run review → render — executed
  locally with the same commands the workflow runs; see the Step-4
  report for the transcript.

## Follow-ups (not blocking the pilot)

- **Live-model proof is still unproven.** Mock golden 26/26 proves the
  harness/scoring only. Cross-model verdict agreement (≥85% across ≥3
  families) needs live runs with real keys (FR-15). The pilot will
  generate live reviews, but do not cite its early verdicts as proof
  of model quality until a live golden matrix exists.
- **Cost watch:** Ergo is ~$1/$3 per M input/output tokens; a typical
  PR review is a few cents, but a very large diff on a 3-OS matrix
  runs the model 3×. If cost matters, drop the macOS/Windows matrix
  entries and keep Linux only.
- **GitLab `sast:` attachment is best-effort:** GitLab expects its own
  code-quality schema, so treat `review.sarif` as the dashboard
  artifact and `review.json` as canonical (see `adapters/ci/README.md`).
- **GitLab MR-note posting needs `api` scope on `CI_JOB_TOKEN`;**
  otherwise posting warns and the artifacts still carry the report.

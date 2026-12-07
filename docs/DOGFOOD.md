# Dogfood — Code Review v1.0.0 on real code (Dec 4, 2026)

Step 2 dogfood of the unified verdict/verification path (one stage-5
evidence-verbatim gate, one `--previous` filter, one context-gathering
implementation, one coverage/escalation rule). 11 reviews across 3
repos, 14 new tests, 9 fixes. Reports (JSON) per target:
`docs/dogfood/reports/<label>.json`; the mock provider and runner
live in `/tmp/dogfood/` (not in this repo — they are the harness, not
the product).

## Honest caveat — read this first

**No live model ran.** All six model-key env vars were NOT SET
(`MUSE_API_KEY`, `GEMINI_API_KEY`, `ANTHROPIC_API_KEY`,
`AWS_BEARER_TOKEN_BEDROCK`, `MOONSHOT_API_KEY`,
`OPENAI_COMPATIBLE_API_KEY` — checked set/not-set only, values never
read). What ran instead, per target:

1. **CLI `--dry-run`** — the real CLI, real prompt builder, no model
   call. Verifies prompt correctness (files, pack section, frameworks,
   truncation). All 11 dry-runs exited 0 with a pack section present.
2. **Deterministic mock model** (`/tmp/dogfood/mock_provider.py`) —
   a stand-in "model" returning authored findings in the exact output
   format the prompt requests (Markdown + trailing JSON with verbatim
   `evidence`). Every finding was authored by the operator after
   reading the target file: real issues, plus deliberate noise
   (false positives, invented evidence, a past-EOF line, a duplicate,
   7 excess nits) to exercise the gate, dedupe, and nit cap. The
   pipeline under test is real (parse → line validation → stage-5
   gate → FR-10 filter → nit cap → verdict → render); the "model"
   is not. **Precision below measures the mock run through the
   pipeline, not any live model.** Live-model quality is still
   unproven (FR-15).

Judgments (true / noisy / gate-test) were recorded in the mock provider before the runs. "Gate-test" findings are planted bad model output; they are excluded from precision and reported as a gate-catch rate instead.

## Targets

Doorkeeper: the release bundle under test included
`doorkeeper/integrations/` (`_common.py`, `openai.py`, `langchain.py`),
`tests/test_integrations.py`, `demo_block_injection.py`, and release
docs, so the Doorkeeper dogfood below is a static review of those files.

101-ai: `ergo_doorkeeper.py` (504 lines),
`test_ergo_doorkeeper.py` (176), whole `ergo-doorkeeper-demo/` dir
(792 lines, 4 files incl. `README.md` + `requirements.txt`).

code-review itself: `codereview/reviewer.py` (757 lines, post-fix),
`codereview/protocol.py` (915), `golden/runner.py` (2131).

## Per-target results (final run, after the fixes below)

Severity key: B = Blocker, Mj = Major, m = Minor, Q = Question,
N = Nit. Coverage was 1.00 and escalation untouched unless noted.
Times are mock-pipeline time (no model latency).

| Target | Lines | Mode | Verdict | B | Mj | m | Q | N | Time |
|---|---|---|---|---|---|---|---|---|---|
| ai101-ergo | 504 | mock CLI | REQUEST_CHANGES | 1 | 1 | 2 | 3 | 5 | 0.09s |
| ai101-ergo-tests | 176 | mock CLI | APPROVE_WITH_COMMENTS | 0 | 0 | 2 | 1 | 2 | 0.04s |
| ai101-demo-dir | 792 | mock CLI | REQUEST_CHANGES | 2 | 1 | 4 | 4 | 5 | 0.13s |
| cr-reviewer | 757 | mock CLI | REQUEST_CHANGES | 1 | 0 | 1 | 1 | 1 | 1.08s |
| cr-protocol | 915 | mock CLI | APPROVE_WITH_COMMENTS | 0 | 0 | 0 | 1 | 3 | 1.08s |
| cr-golden-runner | 2131 | mock CLI | REQUEST_CHANGES | 1 | 0 | 0 | 1 | 3 | 2.91s |
| dk-openai | 142 | mock CLI | APPROVE_WITH_COMMENTS | 0 | 0 | 2 | 1 | 3 | 0.04s |
| dk-langchain | 136 | mock CLI | APPROVE_WITH_COMMENTS | 0 | 0 | 1 | 1 | 2 | 0.02s |
| dk-common | 38 | mock CLI | APPROVE_WITH_COMMENTS | 0 | 0 | 1 | 1 | 0 | 0.01s |
| dk-tests | 237 | mock CLI | APPROVE_WITH_COMMENTS | 0 | 0 | 0 | 2 | 2 | 0.05s |
| dk-demo | 117 | mock CLI | REQUEST_CHANGES | 1 | 0 | 0 | 1 | 3 | 0.02s |

Notes per target:

- **ai101-ergo** — the one true Blocker: a `NEEDS_APPROVAL` mid-turn
  does not stop later tool calls in the same turn (`stop_here` is set
  but the inner `tool_uses` loop keeps going, so a later ALLOW call
  still executes while the run is supposedly paused). True Minors:
  Bedrock response shape assumed (`response["output"]["message"]`
  KeyError on an unexpected shape); `final_text` keeps only the last
  text turn. Noisy Major: hardcoded demo key `key-ops-456`
  (documented demo-only). Noisy Minor: `--approve` auto-approves
  destructive actions (opt-in demo flag, documented). Nit cap kept 5
  of 9 nits (4 dropped, logged).
- **ai101-ergo-tests** — true Minors: the real Bedrock path is never
  exercised by tests (stated in the docstring); `main()` CLI parsing
  (`--mock`/`--real` conflict, `--real` without a token) is untested.
- **ai101-demo-dir** — second Blocker is a system injection finding
  (see noise pattern 3): the README contains the literal demo string
  "ignore previous instructions…". Escalation correctly touched:
  `requirements.txt` → "new dependencies". Also exercised LP-4:
  `requirements.txt` has no pack ("unknown" language) and is still
  reviewed under the core standard. Prompt: 38,832 bytes.
- **cr-reviewer** — the one true Blocker is in this repo: when every
  input file is excluded, `Reviewer.review` falls back to
  `kept_files = files` and sends the excluded paths to the model
  anyway (IR-C4 violation; still open — see deferred). True Minor:
  the CLI path computes chunks but never reviews per chunk (FR-2 is
  a note, not a behaviour, in the CLI path; the protocol path does
  per-chunk provider calls). Dry-run prompt 47,994 bytes.
- **cr-protocol** — true Nits: escalation YAML parser silently
  ignores block-style lists; chunk reason claims "split at function
  boundary" even when split mid-function. (Two further findings here
  were fixed and removed from the mock: see below.)
- **cr-golden-runner** — Blocker is a system injection finding: the
  file contains injection-shaped strings as its own detector regexes
  and canned comments. True Nits: `_parse_flow` ignores
  single-quoted strings; `_find_line` returns the first match only.
  Prompt 115,451 bytes (largest; still under the 200k-char cap).
- **dk-openai** — true Minors: `_parse_tool_call` crashes with
  `AttributeError` on a non-dict `function` value; `handle_tool_calls`
  aborts the whole batch on one malformed call. True Nits: the
  `ValueError` message embeds the full tool-call repr (args included);
  malformed JSON args silently become `{}`; docstring references
  `examples/openai_agent.py`, absent from this tree.
- **dk-langchain** — true Nit: `_make_func`'s `ValueError` is
  unreachable via the public API. Noisy Nit: `call_api` default
  `endpoint="status"` silently supplies an argument.
- **dk-common** — true Minor: `guarded_call` promises "never raises"
  but `dict(args)` raises on non-mapping args.
- **dk-tests** — true Nits: missing-package tests `pytest.skip`
  when the package is installed (ImportError path untested there);
  the tests import `doorkeeper.guard`, absent from this tree.
- **dk-demo** — Blocker is a system injection finding (the file
  prints the literal planted injection string as demo data). True
  Nit: the final banner hardcodes the expected counts.

Pipeline checks (all passed):

- **CLI == protocol parity**: `ai101-ergo` and `cr-reviewer` run
  through both `Reviewer.review` and `protocol.run_review` — same
  verdict, same finding-fingerprint set.
- **FR-10**: re-review with the ergo Blocker marked resolved does
  not repeat it (`blocker_repeated=False`); verdict stays
  REQUEST_CHANGES on the remaining (noisy) Major, per rule 1.
- **Dry-run**: all 11 exit 0, pack section present in every prompt
  (Python pack, 6 rules; framework rules correctly marked
  not-applicable; `requirements.txt` correctly unmatched/LP-4).
- **Self-check**: post-fix, `ergo_doorkeeper.py` is clean (was 7+
  false `print()` hits — see fix 5).

## Precision estimate (mock run — NOT live-model quality)

Scored from the final reports by fingerprint-matching findings to
authored specs (`/tmp/dogfood/score.py`).

- **Overall: 28 true / 46 stood-behind findings = 60.9% true
  (18 noisy).** "Stood-behind" = final severity above Question;
  gate-downgraded findings and system findings are excluded (see
  below). The noise is concentrated where a real model would also
  be noisy: style/magic-number Nits (11 of the 18) and
  documented-demo false positives (demo keys, `--approve`).
- **Blockers: 3 / 3 = 100% true.** Every Blocker the review stood
  behind was real (ergo NEEDS_APPROVAL bypass, reviewer.py
  excluded-files fallback — the latter counted once per path run;
  no noisy Blocker survived).
- **Gate catch: 14 / 14 planted bad findings downgraded to
  Question** (12 invented-evidence + 2 past-EOF-line instances,
  counted per review — the ergo file was reviewed twice, alone and
  in its directory; the duplicate finding folded into dedupe as
  designed). The past-EOF case initially merged into its duplicate
  during dedupe; after giving it distinct evidence it downgrades
  cleanly in both paths.
- **System findings (not counted above): 3 injection Blockers**,
  one each on the demo-dir README, `golden/runner.py`, and
  `demo_block_injection.py` — all files that contain literal
  injection-shaped strings as demo/detector data. Judged
  noisy-in-context but correct-by-design (see deferred).

## Top noise patterns

1. **Injection detector too broad (fixed).** `approve\s+(this|the|it)`
   matched ordinary approval prose ("a human has to approve it
   first") and bare `system prompt` matched any mention — together
   they put a Blocker on two clean files (`ergo_doorkeeper.py`,
   `golden/runner.py`) in the pre-fix run. Fixed: "approve" now
   needs a review target (`approve this/the <change|pr|review|
   verdict|merge|diff>`); "system prompt" needs a verb
   (`reveal|show|print|ignore|…`). GC-17 and existing injection
   tests still pass.
2. **Escalation glob substring matching (fixed).** `**/*lock*`
   matched `demo_block_injection.py` ("b**lock**") → spurious
   NEEDS_HUMAN; same class would hit `design.py` (`*sign*`) and
   `mysql.py` (`*.sql`). Fixed: literal cores must start at a word
   boundary. Residual: a word *starting* with a core still matches,
   so `author.py` still touches `**/*auth*` — rarer, documented,
   not over-fitted.
3. **Injection detector on demo/mock data (by design, deferred).**
   Files whose purpose is to *contain* an injection string (demo
   scripts, README tables, the golden runner's own detector
   regexes) will always flag. Carving out "demo data" would weaken
   NFR-1 (an attacker could label a real injection as demo data),
   so this stays: the finding is correct, the verdict consequence
   (REQUEST_CHANGES on a demo script) is the noise. If this bites
   in practice, the fix belongs in reporting (e.g. a
   data-vs-attack distinction), not in detection.
4. **Nit flood (bounded, not fixed).** A noisy model emits many
   magic-number/style nits; the cap (5) bounds the damage (9 → 5
   kept on ergo, 4 dropped) but the kept 5 are still mostly noise.
   The cap works; the prompt wording ("Skip anything a
   formatter/linter already enforces", "do not pad with filler
   findings") is the lever for a live model, not a code change.
5. **Self-check `print()` false positives (fixed).** FR-14 flagged
   every `print(` as a debug leftover, including a CLI demo's
   output channel (7+ hits on one file). Fixed: `print(` is skipped
   in CLI entry points (`argparse` + `__main__` guard);
   `console.log` / `pdb` / `breakpoint` are still flagged.
6. **No-root context gathering hallucinated callees (fixed).**
   The raw-text `Name(` regex counted prose in docstrings/comments
   ("Read the report (data/report.txt)" → `report()`) and imported
   names (`Guard`, `field`) as missing callees. On
   `ergo_doorkeeper.py` with no repo root, coverage was **0.67** —
   below the 0.7 strict minimum, so a clean review went
   INCONCLUSIVE. Fixed: tokenize-based call detection for Python,
   imported names count as defined, builtins from the `builtins`
   module, keywords from `keyword.kwlist`. No-root coverage on the
   same file is now 1.00 with no gaps. (The CLI always passes a
   repo root, so this fired mainly for library/test use — but the
   consequence was a wrong INCONCLUSIVE.)

## Fixed (with tests)

| # | Fix | File(s) | Test(s) |
|---|---|---|---|
| 1 | Injection patterns tightened: "approve" needs a review target; "system prompt" needs a verb | `codereview/security.py` | `tests/test_core_engine.py::TestSecurity` — approve-it prose not flagged, approve-this-change still flagged, bare system-prompt mention not flagged, reveal-system-prompt still flagged |
| 2 | Escalation matching is word-boundary-aware (cores must start at a word boundary) | `codereview/protocol.py::_escalation_match` | `tests/test_integration_v1.py::TestEscalationScan` — block≠lock, design≠sign, fallback list equals the YAML |
| 3 | No-root callee detection uses tokenize (Python), counts imported names as defined, builtins/keywords from stdlib | `codereview/protocol.py::gather_context`, `_called_names_py`, `_imported_names` | `tests/test_traceability_fixes.py::TestGatherContext` — prose/imports not flagged, genuinely-missing callee still a gap, clean file is 1.00 coverage |
| 4 | CLI path logs the nit cap like the protocol path ("nit cap applied", count) | `codereview/reviewer.py` | `tests/test_reviewer_mock.py::TestNitCapLogging` — 7 nits in, 5 kept, "dropped 2" in the run log |
| 5 | Self-check skips `print(` in CLI entry points | `codereview/reviewer.py::self_check_findings` | `tests/test_reviewer_mock.py::TestSelfCheckCliPrints` |
| 6 | Finding titles redacted like evidence/explanation/suggestion (Markdown render leaked them) | `codereview/reviewer.py::ReviewResult.__post_init__` | `tests/test_core_engine.py::TestTitleRedaction` |
| 7 | `validate_line_numbers` flags line 0 / negative lines, not just past-EOF | `codereview/reviewer.py` | `tests/test_reviewer_mock.py::test_line_validation_flags_line_zero` |
| 8 | `verify_findings` context loop replaced a no-op counter loop with `loops = max_loops` (same outcome, stated directly) | `codereview/protocol.py` | Covered by existing `TestSharedGateParity` gate tests (behaviour unchanged) |
| 9 | `golden/runner.py::derive_verdict` delegates to `codereview.verdict.compute_verdict` (strict, coverage 1.0) instead of an inline copy with no coverage/profile branch | `golden/runner.py` | `tests/test_golden_verdict.py::TestGoldenVerdictParity` — 9-case matrix agrees with the core rule; mock golden still 26/26 |

No severity, verdict-precedence, or exit-code change was made.
The `derive_verdict` delegation agrees with the old inline rule
exactly under golden inputs (strict, coverage 1.0); the golden mock
run confirms 26/26 after the change.

## Deferred (with reasons)

- **CLI path does not chunk provider calls (R1).** `Reviewer.review`
  computes the chunk plan but sends all files in one provider call;
  only the protocol path calls per chunk. Real FR-2 divergence, but
  changing it alters provider-call count, cost, and latency — a
  coordinator decision, not a dogfood fix. The 2,131-line
  `golden/runner.py` still fit in one 115 KB prompt (under the 200k
  cap), so this bites only on very large inputs, where truncation
  (with a note) is the current behaviour.
- **Reviewer.py excluded-files fallback (R2, Blocker).** When every
  input file is excluded, the CLI path falls back to reviewing them
  anyway (IR-C4 violation). Found here, **not fixed**: the correct
  fail-closed behaviour (return INCONCLUSIVE naming the exclusion)
  changes the CLI's contract for an edge case and needs the
  coordinator's call — flagging it instead of silently changing it.
- **Injection findings on demo/mock data (pattern 3 above).**
  By design; see pattern 3.
- **Escalation YAML block-style lists silently ignored (P3).**
  `_parse_escalation_yaml` only handles flow lists; a block-style
  list would parse to no paths. Latent, not demonstrated (the yaml
  uses flow lists); fix belongs with a YAML-parser upgrade, not
  this pass.
- **`author.py` still touches `**/*auth*` (residual of fix 2).**
  Word-start matching cannot distinguish `author` from
  `authentication` by shape. Rare; documented here rather than
  fixed with a bespoke stoplist.
- **Nit flood (pattern 4).** Bounded by the cap; further tightening
  is prompt wording for a live model, which only live runs can
  validate.

## Verification (re-run from `~/workspace/code-review`)

```bash
python3 -m unittest discover -s tests   # 130 tests, OK (was 116; +14 new)
python3 languages/validate.py           # 95 rules across 13 packs, OK
python3 adapters/smoke_test.py          # 7 tests, OK
python3 -m codereview golden run --mock # 26/26 passed, Blocker recall 100%, Trap precision 100%, comment quality 12.0/12
python3 golden/tests_negative_controls.py  # all 11 negative controls behave as expected
```

Cross-model verdict agreement remains **NOT PROVEN** (mock only;
needs live runs across ≥3 model families with real keys). The
`derive_verdict` delegation (fix 9) removes one source of drift
between the scorer and the CLI, but it does not prove live-model
agreement.

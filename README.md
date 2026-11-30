# fail-open-ast-audit

**Find the defaults that report success nobody measured.** Static AST pass over Python —
no imports, no execution, no network, no dependencies. Reads a tree, a single file, or a
shipped `.whl` in place, without extracting it.

```bash
uvx --from git+https://github.com/alexisromtz-lab/fail-open-ast-audit@v0.2.0 fail-open-audit path/to/repo
```

Exit codes are deterministic: `0` clean · `1` a failure path is read as success ·
`2` nothing measured · `3` some sources could not be parsed, so the count is a lower bound.

Auditing what a library actually ships is faster than auditing its repository, and it
leaves the test suite out without having to declare it:

```bash
pip download --no-deps -d /tmp/subj prefect==3.9.5
uvx --from git+https://github.com/alexisromtz-lab/fail-open-ast-audit@v0.2.0 \
  fail-open-audit /tmp/subj/prefect-3.9.5-py3-none-any.whl --json
```

The wheel is read in memory through `zipfile` and never extracted, so the subject tree is
untouched and loci read `package.whl::inner/path.py:line`.

## Six forms, two strata

| form | shape it catches | stratum | default |
|---|---|:--:|---|
| `DEFAULT_SUCCESS` | `.get("ok" \| "success" \| "passed", True)` | 1 | blocks |
| `ERROR_NEGADO` | `not d.get("error" \| "errors", False)` as a guard | 1 | blocks |
| `EXCEPT_TRUE` | `except ...: return True` with no raise | 2 | counted |
| `ALL_VACUO` | `all(...)` over `d.get(k, [])` or `x or []` | 2 | counted |
| `EXCEPT_PASS` | `except ...: pass` | 2 | counted |
| `ASSERT_VALIDACION` | `assert` in production code (`python -O` erases it) | 2 | counted |

The split is measured, not taste. Stratum 1 is the pair whose *vocabulary* names a
verdict: `ok`, `success`, `passed`, `error`. Absence there has exactly one reading —
a build that never ran becomes a build that passed — and no call site can rescue it.

Stratum 2 is shape-compatible with fail-open but the direction of safety lives in the
caller. `except PermissionError: return True` after `os.kill(pid, 0)` answers "the process
exists, do not reap it": the *safe* answer, not a defect. `all(...)` over an empty
container is the vacuous truth of a universal quantifier — correct logic, wrong only when
the caller needed non-emptiness. `except ImportError: pass` is how every optional
dependency is loaded, and `assert` is a developer aid.

That distinction is not academic. Promoting those two forms to blocking was tried and
measured: on `prefect 3.9.5` stratum 1 returns clean while `EXCEPT_TRUE` fires **6** times
and `ALL_VACUO` once, and all seven are conservative defaults or guarded vacuous truths.
A gate that returns `1` on a healthy orchestrator gets deleted from CI within a week, and a
deleted gate reports nothing at all. So stratum 2 is always counted, always published, and
blocks only when you ask: `--strict`.

```
stratum 1 : 6 blocks by default · COLLAPSE 0 · DEFAULT_SUCCESS 4 · ERROR_NEGADO 2
stratum 2 : 71 blocks only on --strict · EXCEPT_TRUE 4 · ALL_VACUO 0 · EXCEPT_PASS 67 · ASSERT_VALIDACION 0
verdict   : blocking: a failure path is read as success — 71 stratum-2 finding(s) recorded,
            not blocking; rerun with --strict to promote them
```

## The shapes, by hand

```python
# COLLAPSE — a value named as not-measured becomes a measured-looking zero
return record.get("no_medido", 0)          # "we could not look" -> 0
return no_medido if no_medido else False   # ditto

# DEFAULT_SUCCESS (F1) — a verdict key that is born passing
return all(row.get("ok", True) for row in rows)   # a row that never said "ok" passes

# ERROR_NEGADO (F2) — the same absence, read from the other side
if not d.get("errors", []):                # no errors reported -> "no errors"
    proceed()

# EXCEPT_TRUE (F4) and ALL_VACUO (F5) — reported, never blocking by default
try: ...  except Exception: return True    # fail-open here, fail-closed in a liveness probe
return all(x for x in d.get("checks", [])) # true by vacancy, and vacancy is not evidence
```

`COLLAPSE` hides a missing measurement behind a plausible number. `DEFAULT_SUCCESS` is
worse in pipelines: a check that never ran is indistinguishable from a check that passed,
and no "unknown" vocabulary can see it, because the word never appears.

A default of `0` on a verdict key is **not** reported. It narrows the accepted set to the
success code, so a record that omits the key fails loudly. Only the wide default is unsafe.

`MARK` (a non-empty string default) and `NOTICE` (an aggregate filtering on a bare name)
are reported as informational and never block.

## What it says about the population

Every report publishes its coverage next to the finding count, because `0 findings` means
nothing without the denominator:

```
root      : ./pydantic
instrument: fail-open-ast-audit 0.1.2 · subject tree
sources   : 3163 of 3163 .py scanned (100.0%) · 0 test file(s) skipped · 0 unparsed
measured  : 35.41s
findings  : COLLAPSE 0 · DEFAULT_SUCCESS 0 · MARK 0 · NOTICE 0
verdict   : clean: no fail-open default found in the measured population
```

That receipt is v0.1.2 verbatim, when the family had one form; v0.2.0 prints the same
population as two stratum lines instead. It was measured with `--include-tests`. The
default skips test directories and then says so in the verdict itself, with the remainder
spelled out — pydantic's own tree is 2 967 test files against 196 others, so the same
command without the flag measures 68 of 3 163 sources and reads:

```
verdict   : clean: no fail-open default found in the measured population — measured 68
            of 3163 sources; 3095 test file(s) were not measured (rerun with --include-tests)
```

A `0` next to a `2.2%` is not a clean tree. That sentence exists so nobody has to notice it.

Files that fail to parse are listed with their syntax error, never counted as zero. If a
subject uses syntax newer than your interpreter, raise the interpreter and re-run — the
hint is printed for exactly that reason.

## Measured on published wheels

Point it at the artifact, not the repository: `pip download` a wheel and hand the file over.
No clone, no dependencies, no imports, and the population is production code by
construction, so coverage is 1.0 and there is no test-directory remainder to explain.

| subject | wheel | `.py` | stratum 1 | stratum 2 | seconds |
|---|---|---:|---:|---:|---:|
| `crewAIInc/crewAI` | 1.15.45 | 546 | **6** | 71 | 1.32 |
| `PrefectHQ/prefect` | 3.9.5 | 866 | 0 | 555 | 2.46 |
| `stripe/stripe-python` | 17.1.0 | 1 661 | 0 | 24 | 2.53 |
| `dagster-io/dagster` | 1.13.31 | 809 | 0 | 356 | 2.09 |
| `litestar-org/litestar` | 2.25.0 | 374 | 0 | 15 | 0.67 |
| `temporalio/sdk-python` | 1.37.0 | 371 | 0 | 58 | 1.29 |
| `dbt-labs/dbt-core` | 1.12.7 | 231 | 0 | 144 | 0.53 |
| `getsentry/sentry-python` | 3.0.1 | 201 | 0 | 99 | 0.45 |
| `celery/celery` | 5.7.0 | 161 | 0 | 170 | 1.11 |
| `fastapi-users/fastapi-users` | 15.0.5 | 35 | 0 | 8 | 0.06 |
| `encode/httpx` | 0.29.0 | 23 | 0 | 30 | 0.15 |
| `tiangolo/sqlmodel` | — | — | — | — | — |

5 278 production files, 1 530 stratum-2 sites, in 12.7 s of engine time. Six stratum-1 blocks, all of them inside one
module of one subject — `crewai/experimental/evaluation/metrics/tools_metrics.py:180, 192,
331, 352` — and silence on the other 5 277 files. `sqlmodel` is a row and not a zero: its artifact
could not be fetched in this window, so it is reported `NO_MEDIDO`.

That is the measurement behind the strata, and it was taken against a wider population than the
first cut. `EXCEPT_TRUE` (`except: return True`) appears 17 times across four healthy subjects —
prefect 6, celery 7, dagster 3, sentry-sdk 1 — and none of them is a defect: prefect's sit around
`os.kill(pid, 0)`, where `True` means *do not reap the process*, which is the safe answer.
`ALL_VACUO` appears once, in a caller that already guards emptiness. crewAI carries four
`EXCEPT_TRUE` of its own, untriaged, and they do not enter the argument either way. A gate that reds
a healthy release on the first run gets switched off on the second, so the blocking set is only the
forms whose vocabulary names a verdict.

## Measured on real trees (v0.1.2, one form)

| subject | `.py` measured | blocking findings | seconds |
|---|---:|:--:|---:|
| `pydantic/pydantic` | 3 163 | 0 | 35.41 |
| `encode/httpx` | 60 | 0 | 2.61 |
| `scrapy/scrapy` | 557 | 0 | 13.62 |
| `pytest-dev/pytest` | 274 | 0 | 12.99 |
| `pallets/flask` | 83 | 0 | 1.92 |
| `huggingface/smolagents` | 72 | 0 | 1.27 |
| `celery/celery` | 459 | 0 | 24.04 |

4 668 files, seven popular projects, zero blocking findings, zero unparsed, one
informational notice — the false-positive rate you want from a gate you can put in CI. Kept as
it was measured: that receipt belongs to the one-form build, and rewriting it with today's
numbers would hide the day the strata moved.

The tool is not blind: on a real pre-fix tree (a private repository with 806 sources) it
returns exit `1` with

```
scripts/nucleo/verificar_geometria_9.py:227  DEFAULT_SUCCESS  default="success default"
    "cierra": all(x.get("ok", True) for x in ley),
```

and the same tree after the fix returns clean. Signal confirmed, noise measured.

## Use it as a gate

Three lines, no install step of ours to maintain:

```yaml
- uses: alexisromtz-lab/fail-open-ast-audit@v0.2.0
  with:
    path: src            # the action publishes `exit-code` as an output
    strict: "false"      # "true" also blocks on the stratum-2 forms
```

Or call the CLI directly if you already have `uv`:

```yaml
- name: fail-open defaults
  run: uvx --from git+https://github.com/alexisromtz-lab/fail-open-ast-audit@v0.2.0 fail-open-audit src
```

`--json` emits a stable schema (`fail-open-ast-audit/2`) with per-locus findings, their
form and stratum, coverage and the unparsed frontier. `--strict` promotes stratum 2;
`--include-tests` widens the population; `--exclude DIR` skips generated trees;
`--self-test` runs the built-in checks with no arguments.

## Limits, stated

- It reads syntax, not types: an unmeasured value flowing through a variable that changes
  name is invisible. `x = d.get("no_medido", 0); y = x` is caught, `y` is not traced.
- The vocabulary is a closed list (Spanish and English). A project that calls its unknown
  values `banana` will not be seen.
- `ERROR_NEGADO` only fires on the defaulted form, `not d.get("error", False)`. The bare
  `not d.get("error")` is not reported: an absent key and a `None` key are indistinguishable
  syntactically, and guessing there costs precision.
- `EXCEPT_TRUE` reports the shape and cannot know the direction: see the stratum-2 note
  above. That is why it does not block.
- It says nothing about whether the code is correct — only that a default answers a
  question nobody asked.

MIT.

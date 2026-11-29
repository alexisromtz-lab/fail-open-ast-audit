# fail-open-ast-audit

**Find the defaults that report success nobody measured.** Static AST pass over Python —
no imports, no execution, no network, no dependencies.

```bash
uvx --from git+https://github.com/alexisromtz-lab/fail-open-ast-audit fail-open-audit path/to/repo
```

Exit codes are deterministic: `0` clean · `1` a default asserts an unmeasured result ·
`2` nothing measured · `3` some sources could not be parsed, so the count is a lower bound.

## The two shapes it reports

```python
# COLLAPSE — a value named as not-measured becomes a measured-looking zero
return record.get("no_medido", 0)          # "we could not look" -> 0
return no_medido if no_medido else False   # ditto

# DEFAULT_SUCCESS — the mirror: a verdict key that is born passing
return all(row.get("ok", True) for row in rows)   # a row that never said "ok" passes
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
sources   : 3163 of 3163 .py scanned (100.0%) · 0 test file(s) skipped · 0 unparsed
measured  : 35.41s
findings  : COLLAPSE 0 · DEFAULT_SUCCESS 0 · MARK 0 · NOTICE 0
verdict   : clean: no fail-open default found in the measured population
```

That table was measured with `--include-tests`. The default skips test directories and
then says so in the verdict itself, with the remainder spelled out — pydantic's own tree
is 2 967 test files against 196 others, so the same command without the flag measures
68 of 3 163 sources and reads:

```
verdict   : clean: no fail-open default found in the measured population — measured 68
            of 3163 sources; 3095 test file(s) were not measured (rerun with --include-tests)
```

A `0` next to a `2.2%` is not a clean tree. That sentence exists so nobody has to notice it.

Files that fail to parse are listed with their syntax error, never counted as zero. If a
subject uses syntax newer than your interpreter, raise the interpreter and re-run — the
hint is printed for exactly that reason.

## Measured on real trees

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
informational notice — the false-positive rate you want from a gate you can put in CI.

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
- uses: alexisromtz-lab/fail-open-ast-audit@v0.1.1
  with:
    path: src            # the action publishes `exit-code` as an output
```

Or call the CLI directly if you already have `uv`:

```yaml
- name: fail-open defaults
  run: uvx --from git+https://github.com/alexisromtz-lab/fail-open-ast-audit@v0.1.1 fail-open-audit src
```

`--json` emits a stable schema (`fail-open-ast-audit/1`) with per-locus findings, coverage
and the unparsed frontier. `--include-tests` widens the population; `--exclude DIR` skips
generated trees; `--self-test` runs the built-in checks with no arguments.

## Limits, stated

- It reads syntax, not types: an unmeasured value flowing through a variable that changes
  name is invisible. `x = d.get("no_medido", 0); y = x` is caught, `y` is not traced.
- The vocabulary is a closed list (Spanish and English). A project that calls its unknown
  values `banana` will not be seen.
- It says nothing about whether the code is correct — only that a default answers a
  question nobody asked.

MIT.

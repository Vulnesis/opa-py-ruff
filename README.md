# opa-py-ruff

[![Ask DeepWiki](https://deepwiki.com/badge.svg)](https://deepwiki.com/Vulnesis/opa-py-ruff)

Vulnesis OPA/Rego SAST rules — clean-room implementation of [Ruff](https://github.com/astral-sh/ruff) Python linting rules.

## Overview

This repository contains [Open Policy Agent](https://www.openpolicyagent.org/) Rego rules for the [Vulnesis CLI](https://github.com/Vulnesis/cli) SAST scanner. Each rule is a clean-room implementation of a [Ruff](https://docs.astral.sh/ruff/rules/) rule, preserving the original rule metadata (code, linter, summary, fix availability).

- **939 rules** covering Ruff rule codes (rules that ruff itself has removed are deleted, see below)
- **280 rules** with text-based detection, checked against ruff (see [Testing](#testing))
- **191 rules** retired because a text pattern reported code that ruff does not flag (see [Rules retired for precision](#rules-retired-for-precision))
- **468 rules** as stubs (require AST analysis beyond Rego's capability)
- Full Ruff metadata retained in each rule's `metadata` block

The pack prefers precision over recall: a rule that floods code scanning with
findings ruff would not report is worse than a missing rule. Where a rule
cannot be read from the text without guessing, it reports nothing and the
check is left to ruff itself.

## Rule Metadata

Every rule includes:

```rego
metadata := {
    "id": "RUFF-S101",
    "ruff_code": "S101",
    "ruff_linter": "flake8-bandit",
    "ruff_name": "assert",
    "ruff_since": "v0.0.x",
    "ruff_fix": "None",
    "help_uri": "https://docs.astral.sh/ruff/rules/assert/",
    ...
}
```

## Usage

```bash
# Scan with ruff rules only (disable built-in Vulnesis rules)
vulnetix scan --rule Vulnesis/opa-py-ruff --disable-default-rules

# Scan with both built-in and ruff rules
vulnetix scan --rule Vulnesis/opa-py-ruff
```

## Rule Coverage

| Prefix | Count | Linter | Detection |
|--------|-------|--------|-----------|
| A | 6 | flake8-builtins | Stub |
| AIR | 12 | Airflow | Stub |
| ANN | 9 | flake8-annotations | Pattern/Stub |
| ARG | 5 | flake8-unused-arguments | Stub |
| ASYNC | 15 | flake8-async | Pattern/Stub |
| B | 43 | flake8-bugbear | Pattern/Stub |
| BLE | 1 | flake8-blind-except | Pattern |
| C | 20 | flake8-comprehensions | Stub |
| COM | 3 | flake8-commas | Stub |
| D | 47 | pydocstyle | Stub |
| DJ | 7 | flake8-django | Pattern/Stub |
| DTZ | 10 | flake8-datetimez | Pattern/Stub |
| E | 59 | pycodestyle | Pattern/Stub |
| EM | 3 | flake8-errmsg | Pattern |
| ERA | 1 | eradicate | Stub |
| F | 43 | Pyflakes | Pattern/Stub |
| FURB | 36 | refurb | Pattern/Stub |
| G | 8 | flake8-logging-format | Pattern/Stub |
| I | 2 | isort | Stub |
| N | 16 | pep8-naming | Pattern/Stub |
| PERF | 6 | Perflint | Stub |
| PGH | 3 | pygrep-hooks | Pattern |
| PIE | 8 | flake8-pie | Pattern/Stub |
| PLC | 16 | Pylint | Pattern/Stub |
| PLE | 38 | Pylint | Pattern/Stub |
| PLR | 31 | Pylint | Pattern/Stub |
| PLW | 28 | Pylint | Pattern/Stub |
| PT | 29 | flake8-pytest-style | Pattern/Stub |
| PTH | 35 | flake8-use-pathlib | Pattern/Stub |
| PYI | 55 | flake8-pyi | Stub |
| Q | 5 | flake8-quotes | Pattern/Stub |
| RET | 8 | flake8-return | Stub |
| RUF | 71 | Ruff-specific | Pattern/Stub |
| S | 71 | flake8-bandit | Pattern/Stub |
| SIM | 30 | flake8-simplify | Pattern/Stub |
| T | 3 | flake8-debugger | Pattern |
| TC | 9 | flake8-type-checking | Stub |
| TID | 4 | flake8-tidy-imports | Pattern/Stub |
| TRY | 9 | tryceratops | Pattern/Stub |
| UP | 45 | pyupgrade | Pattern/Stub |
| W | 7 | pycodestyle | Pattern/Stub |
| YTT | 10 | flake8-2020 | Pattern/Stub |

## How rules read Python

Rules work on the text of each file, one line at a time, with shared helpers
in `rules/helpers.rego`:

- `helpers.code(line)` is the line with string contents emptied and the
  comment dropped, so a pattern does not match prose or quoted text.
- `helpers.string_lines(lines)` marks the lines that open, sit inside or close
  a triple-quoted string (docstrings, SQL, generated code), which code rules
  skip.
- `helpers.defs(path, lines)` and `helpers.params(d)` read function
  signatures (names, parameters, annotations, defaults, decorators, the
  enclosing class) for the ANN, FBT and N803 rules. Only module-level
  functions and methods directly in a module-level class are classified;
  other defs are skipped rather than guessed.

File-level rules report once per file: CPY001 (no copyright notice in the
first 4096 bytes; `SPDX-FileCopyrightText:` also counts), INP001 (the
directory has no `__init__.py`; files in a project root or its `src/`, files
with a shebang and PEP 723 scripts are exempt, as in ruff), W292 and W391.

The Vulnesis CLI drops a finding whose line is only a comment unless the rule
carries the `comments` tag. Rules whose findings can rightly land on a comment
line (CPY001 and INP001 report line 1, the TD rules, PGH003, PGH004, UP009,
W191, W291 and the PLE25xx control-character rules) carry that tag.

## Rules retired for precision

These rules are kept as files, with their metadata, but report nothing. Each
one used to match on text that does not decide the ruff rule (for example
F841 fired on every indented assignment and CPY001 on every line of every
file). They need an AST, so use ruff itself for them.

| Why a text pattern cannot implement it | Codes |
|----------------------------------------|-------|
| The old pattern spanned several lines or used regex syntax RE2 does not support, so it could never match. | ASYNC100, ASYNC110, B015, B019, B020, B021, B023, B024, B027, B032, FAST002, FURB113, FURB118, FURB132, INT002, ISC002, N804, PERF102, PERF203, PERF401, PERF402, PIE794, PIE796, PLE0118, PLE0241, PLR0206, PLR1704, PLR5501, PLW2101, PLW2901, RET503, RET504, RET505, RET506, RET507, RET508, RUF012, S110, S112, SIM102, SIM103, SIM105, SIM107, SIM108, SIM110, SIM114, SIM116, SIM117, SLOT000, SLOT001, SLOT002, TC005, TD007, TRY201, TRY300, TRY400 |
| Needs name bindings and scopes (what is defined, used or reassigned where), which a line pattern cannot see. | ARG001, ARG002, ARG003, ARG004, ARG005, B007, B014, B031, B033, F811, F821, F841, N805, N806, N815, PLE0117, PLE1142, PLR0124, PLR1714, PLR6301, PLW0128, PLW0406, PLW0602, PLW0642, SIM101, SIM109, SIM212, SIM220, SIM221, TC001, TC002, TC003, TC004, TRY401, UP037 |
| Needs the structure of the enclosing block, loop, try statement or function body. | B025, COM812, COM818, COM819, DJ006, DJ007, DJ008, DJ012, FAST001, FAST003, FURB101, FURB103, FURB148, I001, PERF101, PIE790, PLE0101, PLE0116, PLE0307, PLE0604, PLE0605, PLR1711, PLW0131, RET501, RET502, RUF009, S608, SIM113, TRY004, TRY301 |
| Needs import or type resolution (which object a name refers to). | B005, FBT003, FURB145, FURB164, N818, PD011, PLC0105, PLE1205, PLE1206, PLE1300, PLE1307, PLE1310, PLE1507, PLW1501, RUF005, S310, S313, S314, S315, S316, S317, S318, S319, S609, SIM222, SIM223, UP007 |
| Applies to .pyi stub files, which this pack does not scan, or to typing constructs it cannot read from text. | PYI001, PYI006, PYI007, PYI016, PYI017, PYI020, PYI026, PYI034, PYI042, PYI045, PYI052, PYI055, PYI056, PYI062, PYI063, PYI064, PYI066 |
| The old pattern matched something other than what the ruff rule checks, and no faithful line pattern exists. | DJ003, FURB110, FURB116, FURB152, FURB177, FURB181, PLR0133, RUF017, RUF019, S503, S504, YTT302 |
| Needs string-literal analysis (escapes, implicit concatenation, character tables) beyond a line pattern. | ERA001, ISC001, Q001, Q002, RUF001, RUF002, RUF003, W605 |
| Only fires with project settings ruff reads from its config; with ruff's defaults it reports nothing. | FA100, I002, TID251 |
| Depends on the file's executable bit, which the scan input does not carry. | EXE001, EXE002 |
| Depends on ruff's own diagnostics and noqa bookkeeping. | RUF100 |

## Testing

```bash
# Fixture cases: each changed rule has sources it must and must not flag.
# --ruff also checks every expectation against real ruff.
uv run tests/run_cases.py --ruff

# Compare every rule against ruff on a real checkout: rego count, ruff
# count, and how many rego findings ruff confirms on the same line.
uv run tests/compare.py /path/to/python/checkout --only-noisy
uv run tests/compare.py /path/to/python/checkout --show F401
```

Both need `opa` and `ruff` (or `uvx`) on `PATH`. `compare.py` builds the same
input the Vulnesis CLI does (`file_set`, `file_contents`, `dirs_by_language`,
`scan_root`) and runs `ruff check --isolated --preview --select ALL`, leaving
out files ruff cannot parse.

## Rules Removed Upstream

Rules that ruff has removed upstream are deleted from this pack, so a scan never reports a code that `ruff rule <code>` describes as removed. Checked against ruff 0.17.7:

| Code | Ruff name | Use instead |
|------|-----------|-------------|
| ANN101 | missing-type-self | none, `self` needs no annotation |
| ANN102 | missing-type-cls | none, `cls` needs no annotation |
| E999 | syntax-error | none, syntax errors are reported without a rule code |
| PD901 | pandas-df-variable-name | none |
| PGH001 | pygrep-hooks-eval | S307 |
| PGH002 | deprecated-log-warn | G010 |
| PLR1701 | repeated-isinstance-calls | SIM101 |
| PLR1706 | and-or-ternary | none |
| PT004 | pytest-missing-fixture-name-underscore | none |
| PT005 | pytest-incorrect-fixture-name-underscore | none |
| RUF011 | ruff-static-key-dict-comprehension | B035 |
| RUF035 | ruff-unsafe-markup-use | S704 |
| S320 | suspicious-xmle-tree-usage | none, lxml is safe by default |
| S410 | suspicious-lxml-import | none, lxml is safe by default |
| TRY200 | reraise-no-cause | B904 |
| UP027 | unpacked-list-comprehension | none |
| UP038 | non-pep604-isinstance | none |

## License

Apache-2.0

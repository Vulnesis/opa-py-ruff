# opa-py-ruff

[![Ask DeepWiki](https://deepwiki.com/badge.svg)](https://deepwiki.com/Vulnesis/opa-py-ruff)

Vulnesis OPA/Rego SAST rules — clean-room implementation of [Ruff](https://github.com/astral-sh/ruff) Python linting rules.

## Overview

This repository contains [Open Policy Agent](https://www.openpolicyagent.org/) Rego rules for the [Vulnesis CLI](https://github.com/Vulnesis/cli) SAST scanner. Each rule is a clean-room implementation of a [Ruff](https://docs.astral.sh/ruff/rules/) rule, preserving the original rule metadata (code, linter, summary, fix availability).

- **939 rules** covering Ruff rule codes (rules that ruff itself has removed are retired, see below)
- **471 rules** with regex/pattern-based detection
- **468 rules** as stubs (require AST analysis beyond Rego's capability)
- Full Ruff metadata retained in each rule's `metadata` block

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
| A | 6 | flake8-builtins | Pattern |
| AIR | 12 | Airflow | Stub |
| ANN | 9 | flake8-annotations | Pattern |
| ARG | 5 | flake8-unused-arguments | Pattern/Stub |
| ASYNC | 15 | flake8-async | Pattern |
| B | 43 | flake8-bugbear | Pattern |
| BLE | 1 | flake8-blind-except | Pattern |
| C | 20 | flake8-comprehensions | Stub |
| COM | 3 | flake8-commas | Pattern |
| D | 47 | pydocstyle | Stub |
| DJ | 7 | flake8-django | Pattern |
| DTZ | 10 | flake8-datetimez | Pattern |
| E | 59 | pycodestyle | Pattern |
| EM | 3 | flake8-errmsg | Pattern |
| ERA | 1 | eradicate | Pattern |
| F | 43 | Pyflakes | Pattern/Stub |
| FURB | 36 | refurb | Pattern |
| G | 8 | flake8-logging-format | Pattern |
| I | 2 | isort | Stub |
| N | 16 | pep8-naming | Pattern |
| PERF | 6 | Perflint | Pattern |
| PGH | 3 | pygrep-hooks | Pattern |
| PIE | 8 | flake8-pie | Pattern |
| PLC | 16 | Pylint | Pattern |
| PLE | 38 | Pylint | Pattern |
| PLR | 31 | Pylint | Pattern |
| PLW | 28 | Pylint | Pattern |
| PT | 29 | flake8-pytest-style | Pattern |
| PTH | 35 | flake8-use-pathlib | Pattern |
| PYI | 55 | flake8-pyi | Pattern/Stub |
| Q | 5 | flake8-quotes | Pattern |
| RET | 8 | flake8-return | Pattern |
| RUF | 71 | Ruff-specific | Pattern/Stub |
| S | 71 | flake8-bandit | Pattern |
| SIM | 30 | flake8-simplify | Pattern |
| T | 3 | flake8-debugger | Pattern |
| TC | 9 | flake8-type-checking | Pattern |
| TID | 4 | flake8-tidy-imports | Pattern |
| TRY | 9 | tryceratops | Pattern |
| UP | 45 | pyupgrade | Pattern |
| W | 7 | pycodestyle | Pattern |
| YTT | 10 | flake8-2020 | Pattern |

## Retired Rules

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

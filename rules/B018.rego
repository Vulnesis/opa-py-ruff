# SPDX-License-Identifier: Apache-2.0
# Ruff rule B018 (flake8-bugbear): useless expression
# Clean-room Rego implementation for the Vulnesis CLI input model.

package vulnetix.rules.ruff_b018

import rego.v1

import data.vulnetix.ruff.helpers

metadata := {
	"id": "RUFF-B018",
	"name": "useless expression",
	"description": "Found useless expression. Either assign it to a variable or remove it.",
	"help_uri": "https://docs.astral.sh/ruff/rules/useless-expression/",
	"languages": ["python"],
	"severity": "medium",
	"level": "warning",
	"kind": "sast",
	"cwe": [],
	"capec": [],
	"attack_technique": [],
	"cvssv4": "",
	"cwss": "",
	"tags": ["python", "ruff", "flake8-bugbear", "b"],
	"ruff_code": "B018",
	"ruff_linter": "flake8-bugbear",
	"ruff_name": "useless-expression",
	"ruff_since": "v0.0.100",
	"ruff_fix": "None",
}

_is_py(path) if endswith(path, ".py")
_is_py(path) if endswith(path, ".pyw")

# A statement line that is only a name, an attribute, a number, a bytes
# literal, `None`/`True`/`False`, or one of those negated or parenthesised.
# String literals are never reported (docstrings, attribute docstrings), nor
# are calls, subscripts or operators. The line must start a statement: no
# brackets may be open from earlier lines and the previous line must not end
# in a backslash.

_expr := `^\s*-?\(?\s*([A-Za-z_]\w*(\.[A-Za-z_]\w*)*|\d[\d_]*(\.\d*)?([eE][-+]?\d+)?j?|[bB]"")\s*\)?\s*$`

_keywords := {
	"pass", "break", "continue", "return", "raise", "yield", "del", "global", "nonlocal",
	"import", "await", "async", "else", "try", "finally", "lambda", "from", "assert", "match",
	"case", "type", "print",
}

findings contains finding if {
	some path, content in input.file_contents
	_is_py(path)
	regex.match(`(?m)^\s*-?\(?\s*[\w.]+\s*\)?\s*$`, content)
	lines := split(content, "\n")
	masked := helpers.string_lines(lines)
	some i, line in lines
	regex.match(`^\s*-?\(?\s*[\w."]+\s*\)?\s*$`, line)
	not i in masked
	code := helpers.code(line)
	regex.match(_expr, code)
	word := regex.find_n(`[A-Za-z_]\w*`, code, 1)
	not _keyword(word)
	_statement_start(lines, masked, i)
	finding := {
		"rule_id": metadata.id,
		"message": "Found useless expression. Either assign it to a variable or remove it.",
		"artifact_uri": path,
		"severity": metadata.severity,
		"level": metadata.level,
		"start_line": i + 1,
		"snippet": line,
	}
}

_keyword(word) if word[0] in _keywords

# No bracket opened on an earlier line is still open, and the previous line
# does not continue with a backslash.
_statement_start(lines, masked, i) if {
	depth := sum([_balance(lines[j]) |
		some j in numbers.range(0, i - 1)
		j < i
		not j in masked
	])
	depth == 0
	not _continued(lines, i)
}

_balance(line) := n if {
	code := helpers.code(line)
	n := count(regex.find_n(`[(\[{]`, code, -1)) - count(regex.find_n(`[)\]}]`, code, -1))
}

_continued(lines, i) if {
	i > 0
	regex.match(`\\\s*$`, lines[i - 1])
}

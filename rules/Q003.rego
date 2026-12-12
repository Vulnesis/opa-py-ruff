# SPDX-License-Identifier: Apache-2.0
# Ruff rule Q003 (flake8-quotes): avoidable escaped quote
# Clean-room Rego implementation for the Vulnesis CLI input model.

package vulnetix.rules.ruff_q003

import rego.v1

import data.vulnetix.ruff.helpers

metadata := {
	"id": "RUFF-Q003",
	"name": "avoidable escaped quote",
	"description": "Change outer quotes to avoid escaping inner quotes",
	"help_uri": "https://docs.astral.sh/ruff/rules/avoidable-escaped-quote/",
	"languages": ["python"],
	"severity": "low",
	"level": "warning",
	"kind": "sast",
	"cwe": [],
	"capec": [],
	"attack_technique": [],
	"cvssv4": "",
	"cwss": "",
	"tags": ["python", "ruff", "flake8-quotes", "q"],
	"ruff_code": "Q003",
	"ruff_linter": "flake8-quotes",
	"ruff_name": "avoidable-escaped-quote",
	"ruff_since": "v0.0.88",
	"ruff_fix": "Always",
}

_is_py(path) if endswith(path, ".py")
_is_py(path) if endswith(path, ".pyw")

# The line is split into string-literal tokens from left to right (as in
# Q000). A double-quoted, non-raw literal that escapes a double quote and
# holds no single quote could switch to single quotes and drop the escapes.
findings contains finding if {
	some path, content in input.file_contents
	_is_py(path)
	regex.match(`(?m)\\["']`, content)
	lines := split(content, "\n")
	masked := helpers.string_lines(lines)
	some i, line in lines
	regex.match(`\\["']`, line)
	not i in masked
	helpers.not_comment(line)
	not contains(line, `"""`)
	not contains(line, "'''")
	some tok in regex.find_n(`[rRbBuUfF]{0,2}"(?:[^"\\\n]|\\.)*"|[rRbBuUfF]{0,2}'(?:[^'\\\n]|\\.)*'|#.*$`, line, -1)
	not regex.match(`^[bBuUfF]{0,2}[rR]`, tok)
	not regex.match(`^[bBuU]?[fF]`, tok)
	_needless(regex.replace(tok, `^[rRbBuUfF]{0,2}`, ""))
	finding := {
		"rule_id": metadata.id,
		"message": "Change outer quotes to avoid escaping inner quotes",
		"artifact_uri": path,
		"severity": metadata.severity,
		"level": metadata.level,
		"start_line": i + 1,
		"snippet": line,
	}
}

# Escape sequences are read left to right, so `\\"` is an escaped backslash
# followed by a quote, not an escaped quote.
_escapes(body) := {e | some e in regex.find_n(`\\.`, body, -1)}

_needless(body) if {
	startswith(body, `"`)
	`\"` in _escapes(body)
	not contains(body, "'")
}

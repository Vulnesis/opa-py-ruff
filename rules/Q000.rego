# SPDX-License-Identifier: Apache-2.0
# Ruff rule Q000 (flake8-quotes): bad quotes inline string
# Clean-room Rego implementation for the Vulnesis CLI input model.

package vulnetix.rules.ruff_q000

import rego.v1

import data.vulnetix.ruff.helpers

metadata := {
	"id": "RUFF-Q000",
	"name": "bad quotes inline string",
	"description": "Single quotes found but double quotes preferred",
	"help_uri": "https://docs.astral.sh/ruff/rules/bad-quotes-inline-string/",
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
	"ruff_code": "Q000",
	"ruff_linter": "flake8-quotes",
	"ruff_name": "bad-quotes-inline-string",
	"ruff_since": "v0.0.88",
	"ruff_fix": "Sometimes",
}

_is_py(path) if endswith(path, ".py")
_is_py(path) if endswith(path, ".pyw")

# Each line is split into string-literal tokens (and a trailing comment) from
# left to right, so quotes inside another string or a comment are not read as
# a string. A single-quoted literal is reported unless it contains a double
# quote, which ruff allows to avoid escaping. Lines with triple quotes are
# left to the docstring and multiline rules.
findings contains finding if {
	some path, content in input.file_contents
	_is_py(path)
	regex.match(`(?m)'`, content)
	lines := split(content, "\n")
	masked := helpers.string_lines(lines)
	some i, line in lines
	regex.match(`'`, line)
	not i in masked
	helpers.not_comment(line)
	not contains(line, "'''")
	some tok in regex.find_n(`[rRbBuUfF]{0,2}"(?:[^"\\\n]|\\.)*"|[rRbBuUfF]{0,2}'(?:[^'\\\n]|\\.)*'|#.*$`, line, -1)
	body := regex.replace(tok, `^[rRbBuUfF]{0,2}`, "")
	startswith(body, "'")
	not contains(body, `"`)
	finding := {
		"rule_id": metadata.id,
		"message": "Single quotes found but double quotes preferred",
		"artifact_uri": path,
		"severity": metadata.severity,
		"level": metadata.level,
		"start_line": i + 1,
		"snippet": line,
	}
}

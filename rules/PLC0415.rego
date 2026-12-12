# SPDX-License-Identifier: Apache-2.0
# Ruff rule PLC0415 (Pylint): import outside top level
# Clean-room Rego implementation for the Vulnesis CLI input model.

package vulnetix.rules.ruff_plc0415

import rego.v1

import data.vulnetix.ruff.helpers

metadata := {
	"id": "RUFF-PLC0415",
	"name": "import outside top level",
	"description": "`import` should be at the top-level of a file",
	"help_uri": "https://docs.astral.sh/ruff/rules/import-outside-top-level/",
	"languages": ["python"],
	"severity": "medium",
	"level": "warning",
	"kind": "sast",
	"cwe": [],
	"capec": [],
	"attack_technique": [],
	"cvssv4": "",
	"cwss": "",
	"tags": ["python", "ruff", "pylint", "plc"],
	"ruff_code": "PLC0415",
	"ruff_linter": "Pylint",
	"ruff_name": "import-outside-top-level",
	"ruff_since": "0.12.0",
	"ruff_fix": "None",
}

_is_py(path) if endswith(path, ".py")
_is_py(path) if endswith(path, ".pyw")

# An import whose enclosing block is a function: the nearest earlier code
# line with less indentation is a `def` line. Imports in other indented
# blocks (if, try, with, class) are not reported.
findings contains finding if {
	some path, content in input.file_contents
	_is_py(path)
	regex.match(`(?m)^[ \t]+(import|from)\s+\S`, content)
	lines := split(content, "\n")
	masked := helpers.string_lines(lines)
	some i, line in lines
	regex.match(`^[ \t]+(import|from)\s+\S`, line)
	not i in masked
	not regex.match(`^\s*from\s+__future__\b`, line)
	n := helpers.indent_width(line)
	parents := [j |
		some j in numbers.range(0, i - 1)
		j < i
		not j in masked
		helpers.is_code_line(lines[j])
		helpers.indent_width(lines[j]) < n
	]
	regex.match(`^\s*(async\s+)?def\s.*:\s*(#.*)?$`, lines[max(parents)])
	finding := {
		"rule_id": metadata.id,
		"message": "`import` should be at the top-level of a file",
		"artifact_uri": path,
		"severity": metadata.severity,
		"level": metadata.level,
		"start_line": i + 1,
		"snippet": line,
	}
}

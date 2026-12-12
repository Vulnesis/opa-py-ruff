# SPDX-License-Identifier: Apache-2.0
# Ruff rule PLW0711 (Pylint): binary op exception
# Clean-room Rego implementation for the Vulnesis CLI input model.

package vulnetix.rules.ruff_plw0711

import rego.v1

import data.vulnetix.ruff.helpers

metadata := {
	"id": "RUFF-PLW0711",
	"name": "binary op exception",
	"description": "Exception to catch is the result of a binary `and` operation",
	"help_uri": "https://docs.astral.sh/ruff/rules/binary-op-exception/",
	"languages": ["python"],
	"severity": "medium",
	"level": "warning",
	"kind": "sast",
	"cwe": [],
	"capec": [],
	"attack_technique": [],
	"cvssv4": "",
	"cwss": "",
	"tags": ["python", "ruff", "pylint", "plw"],
	"ruff_code": "PLW0711",
	"ruff_linter": "Pylint",
	"ruff_name": "binary-op-exception",
	"ruff_since": "v0.0.258",
	"ruff_fix": "None",
}

_is_py(path) if endswith(path, ".py")
_is_py(path) if endswith(path, ".pyw")

# The pattern is matched against code only: string contents are emptied,
# comments dropped, and lines inside triple-quoted strings skipped.

findings contains finding if {
	some path, content in input.file_contents
	_is_py(path)
	regex.match(`(?m)^\s*except\s+[\w.]+\s+(or|and)\s+[\w.]+`, content)
	lines := split(content, "\n")
	masked := helpers.string_lines(lines)
	some i, line in lines
	regex.match(`^\s*except\s+[\w.]+\s+(or|and)\s+[\w.]+`, line)
	not i in masked
	regex.match(`^\s*except\s+[\w.]+\s+(or|and)\s+[\w.]+`, helpers.code(line))
	finding := {
		"rule_id": metadata.id,
		"message": "Exception to catch is the result of a binary or operation",
		"artifact_uri": path,
		"severity": metadata.severity,
		"level": metadata.level,
		"start_line": i + 1,
		"snippet": line,
	}
}

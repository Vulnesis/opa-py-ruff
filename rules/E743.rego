# SPDX-License-Identifier: Apache-2.0
# Ruff rule E743 (pycodestyle): ambiguous function name
# Clean-room Rego implementation for the Vulnesis CLI input model.

package vulnetix.rules.ruff_e743

import rego.v1

import data.vulnetix.ruff.helpers

metadata := {
	"id": "RUFF-E743",
	"name": "ambiguous function name",
	"description": "Ambiguous function name: `<value>`",
	"help_uri": "https://docs.astral.sh/ruff/rules/ambiguous-function-name/",
	"languages": ["python"],
	"severity": "low",
	"level": "warning",
	"kind": "sast",
	"cwe": [],
	"capec": [],
	"attack_technique": [],
	"cvssv4": "",
	"cwss": "",
	"tags": ["python", "ruff", "pycodestyle", "e"],
	"ruff_code": "E743",
	"ruff_linter": "pycodestyle",
	"ruff_name": "ambiguous-function-name",
	"ruff_since": "v0.0.35",
	"ruff_fix": "None",
}

_is_py(path) if endswith(path, ".py")
_is_py(path) if endswith(path, ".pyw")

# The pattern is matched against code only: string contents are emptied,
# comments dropped, and lines inside triple-quoted strings skipped.

findings contains finding if {
	some path, content in input.file_contents
	_is_py(path)
	regex.match(`(?m)def\s+(l|O|I)\s*\(`, content)
	lines := split(content, "\n")
	masked := helpers.string_lines(lines)
	some i, line in lines
	regex.match(`def\s+(l|O|I)\s*\(`, line)
	not i in masked
	regex.match(`def\s+(l|O|I)\s*\(`, helpers.code(line))
	finding := {
		"rule_id": metadata.id,
		"message": "Ambiguous function name",
		"artifact_uri": path,
		"severity": metadata.severity,
		"level": metadata.level,
		"start_line": i + 1,
		"snippet": line,
	}
}

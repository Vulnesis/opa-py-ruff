# SPDX-License-Identifier: Apache-2.0
# Ruff rule E721 (pycodestyle): type comparison
# Clean-room Rego implementation for the Vulnesis CLI input model.

package vulnetix.rules.ruff_e721

import rego.v1

import data.vulnetix.ruff.helpers

metadata := {
	"id": "RUFF-E721",
	"name": "type comparison",
	"description": "Use `is` and `is not` for type comparisons, or `isinstance()` for isinstance checks",
	"help_uri": "https://docs.astral.sh/ruff/rules/type-comparison/",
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
	"ruff_code": "E721",
	"ruff_linter": "pycodestyle",
	"ruff_name": "type-comparison",
	"ruff_since": "v0.0.39",
	"ruff_fix": "None",
}

_is_py(path) if endswith(path, ".py")
_is_py(path) if endswith(path, ".pyw")

# The pattern is matched against code only: string contents are emptied,
# comments dropped, and lines inside triple-quoted strings skipped.

findings contains finding if {
	some path, content in input.file_contents
	_is_py(path)
	regex.match(`(?m)\btype\s*\(.*\)\s*[=!]=\s*`, content)
	lines := split(content, "\n")
	masked := helpers.string_lines(lines)
	some i, line in lines
	regex.match(`\btype\s*\(.*\)\s*[=!]=\s*`, line)
	not i in masked
	regex.match(`\btype\s*\(.*\)\s*[=!]=\s*`, helpers.code(line))
	finding := {
		"rule_id": metadata.id,
		"message": "Use `isinstance()` for type comparison",
		"artifact_uri": path,
		"severity": metadata.severity,
		"level": metadata.level,
		"start_line": i + 1,
		"snippet": line,
	}
}

# SPDX-License-Identifier: Apache-2.0
# Ruff rule UP003 (pyupgrade): type of primitive
# Clean-room Rego implementation for the Vulnesis CLI input model.

package vulnetix.rules.ruff_up003

import rego.v1

import data.vulnetix.ruff.helpers

metadata := {
	"id": "RUFF-UP003",
	"name": "type of primitive",
	"description": "Use `{}` instead of `type(...)`",
	"help_uri": "https://docs.astral.sh/ruff/rules/type-of-primitive/",
	"languages": ["python"],
	"severity": "low",
	"level": "warning",
	"kind": "sast",
	"cwe": [],
	"capec": [],
	"attack_technique": [],
	"cvssv4": "",
	"cwss": "",
	"tags": ["python", "ruff", "pyupgrade", "up"],
	"ruff_code": "UP003",
	"ruff_linter": "pyupgrade",
	"ruff_name": "type-of-primitive",
	"ruff_since": "v0.0.155",
	"ruff_fix": "Sometimes",
}

_is_py(path) if endswith(path, ".py")
_is_py(path) if endswith(path, ".pyw")

# The pattern is matched against code only: string contents are emptied,
# comments dropped, and lines inside triple-quoted strings skipped.

findings contains finding if {
	some path, content in input.file_contents
	_is_py(path)
	regex.match(`(?m)\btype\s*\(`, content)
	lines := split(content, "\n")
	masked := helpers.string_lines(lines)
	some i, line in lines
	regex.match(`\btype\s*\(`, line)
	not i in masked
	regex.match(`\btype\s*\(\s*([bBuU]?\"\"|-?\d+(\.\d*)?|True|False)\s*\)`, helpers.code(line))
	finding := {
		"rule_id": metadata.id,
		"message": "Use isinstance() instead of type()",
		"artifact_uri": path,
		"severity": metadata.severity,
		"level": metadata.level,
		"start_line": i + 1,
		"snippet": line,
	}
}

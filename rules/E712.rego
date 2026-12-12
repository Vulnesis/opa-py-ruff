# SPDX-License-Identifier: Apache-2.0
# Ruff rule E712 (pycodestyle): true false comparison
# Clean-room Rego implementation for the Vulnesis CLI input model.

package vulnetix.rules.ruff_e712

import rego.v1

import data.vulnetix.ruff.helpers

metadata := {
	"id": "RUFF-E712",
	"name": "true false comparison",
	"description": "Avoid equality comparisons to `True`; use `<value>:` for truth checks",
	"help_uri": "https://docs.astral.sh/ruff/rules/true-false-comparison/",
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
	"ruff_code": "E712",
	"ruff_linter": "pycodestyle",
	"ruff_name": "true-false-comparison",
	"ruff_since": "v0.0.28",
	"ruff_fix": "Always",
}

_is_py(path) if endswith(path, ".py")
_is_py(path) if endswith(path, ".pyw")

# The pattern is matched against code only: string contents are emptied,
# comments dropped, and lines inside triple-quoted strings skipped.

findings contains finding if {
	some path, content in input.file_contents
	_is_py(path)
	regex.match(`(?m)[=!]=\s*(True|False)|(True|False)\s*[=!]=`, content)
	lines := split(content, "\n")
	masked := helpers.string_lines(lines)
	some i, line in lines
	regex.match(`[=!]=\s*(True|False)|(True|False)\s*[=!]=`, line)
	not i in masked
	regex.match(`[=!]=\s*(True|False)|(True|False)\s*[=!]=`, helpers.code(line))
	finding := {
		"rule_id": metadata.id,
		"message": "Comparison to True/False (use truthiness check)",
		"artifact_uri": path,
		"severity": metadata.severity,
		"level": metadata.level,
		"start_line": i + 1,
		"snippet": line,
	}
}

# SPDX-License-Identifier: Apache-2.0
# Ruff rule PIE808 (flake8-pie): unnecessary range start
# Clean-room Rego implementation for the Vulnesis CLI input model.

package vulnetix.rules.ruff_pie808

import rego.v1

import data.vulnetix.ruff.helpers

metadata := {
	"id": "RUFF-PIE808",
	"name": "unnecessary range start",
	"description": "Unnecessary `start` argument in `range`",
	"help_uri": "https://docs.astral.sh/ruff/rules/unnecessary-range-start/",
	"languages": ["python"],
	"severity": "low",
	"level": "warning",
	"kind": "sast",
	"cwe": [],
	"capec": [],
	"attack_technique": [],
	"cvssv4": "",
	"cwss": "",
	"tags": ["python", "ruff", "flake8-pie", "pie"],
	"ruff_code": "PIE808",
	"ruff_linter": "flake8-pie",
	"ruff_name": "unnecessary-range-start",
	"ruff_since": "v0.0.286",
	"ruff_fix": "Always",
}

_is_py(path) if endswith(path, ".py")
_is_py(path) if endswith(path, ".pyw")

# The pattern is matched against code only: string contents are emptied,
# comments dropped, and lines inside triple-quoted strings skipped.

findings contains finding if {
	some path, content in input.file_contents
	_is_py(path)
	regex.match(`(?m)\brange\s*\(\s*0\s*,\s*[^,()]+\)`, content)
	lines := split(content, "\n")
	masked := helpers.string_lines(lines)
	some i, line in lines
	regex.match(`\brange\s*\(\s*0\s*,\s*[^,()]+\)`, line)
	not i in masked
	regex.match(`\brange\s*\(\s*0\s*,\s*[^,()]+\)`, helpers.code(line))
	finding := {
		"rule_id": metadata.id,
		"message": "Unnecessary start=0 in range",
		"artifact_uri": path,
		"severity": metadata.severity,
		"level": metadata.level,
		"start_line": i + 1,
		"snippet": line,
	}
}

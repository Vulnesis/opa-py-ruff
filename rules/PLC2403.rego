# SPDX-License-Identifier: Apache-2.0
# Ruff rule PLC2403 (Pylint): non ascii import name
# Clean-room Rego implementation for the Vulnesis CLI input model.

package vulnetix.rules.ruff_plc2403

import rego.v1

import data.vulnetix.ruff.helpers

metadata := {
	"id": "RUFF-PLC2403",
	"name": "non ascii import name",
	"description": "Module alias `<value>` contains a non-ASCII character",
	"help_uri": "https://docs.astral.sh/ruff/rules/non-ascii-import-name/",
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
	"ruff_code": "PLC2403",
	"ruff_linter": "Pylint",
	"ruff_name": "non-ascii-import-name",
	"ruff_since": "0.5.0",
	"ruff_fix": "None",
}

_is_py(path) if endswith(path, ".py")
_is_py(path) if endswith(path, ".pyw")

# The pattern is matched against code only: string contents are emptied,
# comments dropped, and lines inside triple-quoted strings skipped.

findings contains finding if {
	some path, content in input.file_contents
	_is_py(path)
	regex.match(`(?m)[^\x00-\x7F]`, content)
	lines := split(content, "\n")
	masked := helpers.string_lines(lines)
	some i, line in lines
	regex.match(`[^\x00-\x7F]`, line)
	not i in masked
	regex.match(`^\s*(from\s+\S+\s+)?import\s+.*[^\x00-\x7F]`, helpers.code(line))
	finding := {
		"rule_id": metadata.id,
		"message": "Non-ASCII import alias",
		"artifact_uri": path,
		"severity": metadata.severity,
		"level": metadata.level,
		"start_line": i + 1,
		"snippet": line,
	}
}

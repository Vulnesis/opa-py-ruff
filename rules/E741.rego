# SPDX-License-Identifier: Apache-2.0
# Ruff rule E741 (pycodestyle): ambiguous variable name
# Clean-room Rego implementation for the Vulnesis CLI input model.

package vulnetix.rules.ruff_e741

import rego.v1

import data.vulnetix.ruff.helpers

metadata := {
	"id": "RUFF-E741",
	"name": "ambiguous variable name",
	"description": "Ambiguous variable name: `<value>`",
	"help_uri": "https://docs.astral.sh/ruff/rules/ambiguous-variable-name/",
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
	"ruff_code": "E741",
	"ruff_linter": "pycodestyle",
	"ruff_name": "ambiguous-variable-name",
	"ruff_since": "v0.0.34",
	"ruff_fix": "None",
}

_is_py(path) if endswith(path, ".py")
_is_py(path) if endswith(path, ".pyw")

# The pattern is matched against code only: string contents are emptied,
# comments dropped, and lines inside triple-quoted strings skipped.

findings contains finding if {
	some path, content in input.file_contents
	_is_py(path)
	regex.match(`(?m)^\s*(l|O|I)\s*(:[^=]+)?=[^=]|\bfor\s+(l|O|I)\s+in\b|\bas\s+(l|O|I)\b|\blambda\s+(l|O|I)\s*:|^\s*global\s+(l|O|I)\b`, content)
	lines := split(content, "\n")
	masked := helpers.string_lines(lines)
	some i, line in lines
	regex.match(`^\s*(l|O|I)\s*(:[^=]+)?=[^=]|\bfor\s+(l|O|I)\s+in\b|\bas\s+(l|O|I)\b|\blambda\s+(l|O|I)\s*:|^\s*global\s+(l|O|I)\b`, line)
	not i in masked
	regex.match(`^\s*(l|O|I)\s*(:[^=]+)?=[^=]|\bfor\s+(l|O|I)\s+in\b|\bas\s+(l|O|I)\b|\blambda\s+(l|O|I)\s*:|^\s*global\s+(l|O|I)\b`, helpers.code(line))
	finding := {
		"rule_id": metadata.id,
		"message": "Ambiguous variable name",
		"artifact_uri": path,
		"severity": metadata.severity,
		"level": metadata.level,
		"start_line": i + 1,
		"snippet": line,
	}
}

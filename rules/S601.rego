# SPDX-License-Identifier: Apache-2.0
# Ruff rule S601 (flake8-bandit): paramiko call
# Clean-room Rego implementation for the Vulnesis CLI input model.

package vulnetix.rules.ruff_s601

import rego.v1

import data.vulnetix.ruff.helpers

metadata := {
	"id": "RUFF-S601",
	"name": "paramiko call",
	"description": "Possible shell injection via Paramiko call; check inputs are properly sanitized",
	"help_uri": "https://docs.astral.sh/ruff/rules/paramiko-call/",
	"languages": ["python"],
	"severity": "high",
	"level": "error",
	"kind": "sast",
	"cwe": [78],
	"capec": [],
	"attack_technique": [],
	"cvssv4": "",
	"cwss": "",
	"tags": ["python", "ruff", "flake8-bandit", "s"],
	"ruff_code": "S601",
	"ruff_linter": "flake8-bandit",
	"ruff_name": "paramiko-call",
	"ruff_since": "v0.0.270",
	"ruff_fix": "None",
}

_is_py(path) if endswith(path, ".py")
_is_py(path) if endswith(path, ".pyw")

# The pattern is matched against code only: string contents are emptied,
# comments dropped, and lines inside triple-quoted strings skipped.

findings contains finding if {
	some path, content in input.file_contents
	_is_py(path)
	regex.match(`\bparamiko\b`, content)
	regex.match(`(?m)\.exec_command\s*\(`, content)
	lines := split(content, "\n")
	masked := helpers.string_lines(lines)
	some i, line in lines
	regex.match(`\.exec_command\s*\(`, line)
	not i in masked
	regex.match(`\.exec_command\s*\(`, helpers.code(line))
	finding := {
		"rule_id": metadata.id,
		"message": "Paramiko: possible shell injection via exec_command",
		"artifact_uri": path,
		"severity": metadata.severity,
		"level": metadata.level,
		"start_line": i + 1,
		"snippet": line,
	}
}

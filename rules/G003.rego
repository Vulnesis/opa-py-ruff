# SPDX-License-Identifier: Apache-2.0
# Ruff rule G003 (flake8-logging-format): logging string concat
# Clean-room Rego implementation for the Vulnesis CLI input model.

package vulnetix.rules.ruff_g003

import rego.v1

import data.vulnetix.ruff.helpers

metadata := {
	"id": "RUFF-G003",
	"name": "logging string concat",
	"description": "Logging statement uses `+`",
	"help_uri": "https://docs.astral.sh/ruff/rules/logging-string-concat/",
	"languages": ["python"],
	"severity": "low",
	"level": "warning",
	"kind": "sast",
	"cwe": [],
	"capec": [],
	"attack_technique": [],
	"cvssv4": "",
	"cwss": "",
	"tags": ["python", "ruff", "flake8-logging-format", "g"],
	"ruff_code": "G003",
	"ruff_linter": "flake8-logging-format",
	"ruff_name": "logging-string-concat",
	"ruff_since": "v0.0.236",
	"ruff_fix": "None",
}

_is_py(path) if endswith(path, ".py")
_is_py(path) if endswith(path, ".pyw")

# The pattern is matched against code only: string contents are emptied,
# comments dropped, and lines inside triple-quoted strings skipped.

findings contains finding if {
	some path, content in input.file_contents
	_is_py(path)
	regex.match(`(?m)\+`, content)
	lines := split(content, "\n")
	masked := helpers.string_lines(lines)
	some i, line in lines
	regex.match(`\+`, line)
	not i in masked
	regex.match(`\blogging\.(debug|info|warning|warn|error|critical|exception)\s*\(\s*\w*\"\"\s*\+|\blogging\.(debug|info|warning|warn|error|critical|exception)\s*\(\s*\w+\s*\+\s*\w*\"\"`, helpers.code(line))
	finding := {
		"rule_id": metadata.id,
		"message": "Logging uses concatenation",
		"artifact_uri": path,
		"severity": metadata.severity,
		"level": metadata.level,
		"start_line": i + 1,
		"snippet": line,
	}
}

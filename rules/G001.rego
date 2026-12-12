# SPDX-License-Identifier: Apache-2.0
# Ruff rule G001 (flake8-logging-format): logging string format
# Clean-room Rego implementation for the Vulnesis CLI input model.

package vulnetix.rules.ruff_g001

import rego.v1

import data.vulnetix.ruff.helpers

metadata := {
	"id": "RUFF-G001",
	"name": "logging string format",
	"description": "Logging statement uses `str.format`",
	"help_uri": "https://docs.astral.sh/ruff/rules/logging-string-format/",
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
	"ruff_code": "G001",
	"ruff_linter": "flake8-logging-format",
	"ruff_name": "logging-string-format",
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
	regex.match(`(?m)\.format\s*\(`, content)
	lines := split(content, "\n")
	masked := helpers.string_lines(lines)
	some i, line in lines
	regex.match(`\.format\s*\(`, line)
	not i in masked
	regex.match(`\blogging\.(debug|info|warning|warn|error|critical|exception|log)\s*\(\s*\w*\"\"\.format\s*\(`, helpers.code(line))
	finding := {
		"rule_id": metadata.id,
		"message": "Logging uses %-format",
		"artifact_uri": path,
		"severity": metadata.severity,
		"level": metadata.level,
		"start_line": i + 1,
		"snippet": line,
	}
}

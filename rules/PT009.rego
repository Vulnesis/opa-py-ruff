# SPDX-License-Identifier: Apache-2.0
# Ruff rule PT009 (flake8-pytest-style): pytest unittest assertion
# Clean-room Rego implementation for the Vulnesis CLI input model.

package vulnetix.rules.ruff_pt009

import rego.v1

import data.vulnetix.ruff.helpers

metadata := {
	"id": "RUFF-PT009",
	"name": "pytest unittest assertion",
	"description": "Use a regular `assert` instead of unittest-style `<value>`",
	"help_uri": "https://docs.astral.sh/ruff/rules/pytest-unittest-assertion/",
	"languages": ["python"],
	"severity": "low",
	"level": "warning",
	"kind": "sast",
	"cwe": [],
	"capec": [],
	"attack_technique": [],
	"cvssv4": "",
	"cwss": "",
	"tags": ["python", "ruff", "flake8-pytest-style", "pt"],
	"ruff_code": "PT009",
	"ruff_linter": "flake8-pytest-style",
	"ruff_name": "pytest-unittest-assertion",
	"ruff_since": "v0.0.208",
	"ruff_fix": "Sometimes",
}

_is_py(path) if endswith(path, ".py")
_is_py(path) if endswith(path, ".pyw")

# The pattern is matched against code only: string contents are emptied,
# comments dropped, and lines inside triple-quoted strings skipped.

findings contains finding if {
	some path, content in input.file_contents
	_is_py(path)
	regex.match(`(?m)self\.assert[A-Z]`, content)
	lines := split(content, "\n")
	masked := helpers.string_lines(lines)
	some i, line in lines
	regex.match(`self\.assert[A-Z]`, line)
	not i in masked
	regex.match(`self\.assert[A-Z]`, helpers.code(line))
	finding := {
		"rule_id": metadata.id,
		"message": "Use pytest assert instead of unittest assertion",
		"artifact_uri": path,
		"severity": metadata.severity,
		"level": metadata.level,
		"start_line": i + 1,
		"snippet": line,
	}
}

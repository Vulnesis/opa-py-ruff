# SPDX-License-Identifier: Apache-2.0
# Ruff rule B006 (flake8-bugbear): mutable argument default
# Clean-room Rego implementation for the Vulnesis CLI input model.

package vulnetix.rules.ruff_b006

import rego.v1

import data.vulnetix.ruff.helpers

metadata := {
	"id": "RUFF-B006",
	"name": "mutable argument default",
	"description": "Do not use mutable data structures for argument defaults",
	"help_uri": "https://docs.astral.sh/ruff/rules/mutable-argument-default/",
	"languages": ["python"],
	"severity": "medium",
	"level": "warning",
	"kind": "sast",
	"cwe": [],
	"capec": [],
	"attack_technique": [],
	"cvssv4": "",
	"cwss": "",
	"tags": ["python", "ruff", "flake8-bugbear", "b"],
	"ruff_code": "B006",
	"ruff_linter": "flake8-bugbear",
	"ruff_name": "mutable-argument-default",
	"ruff_since": "v0.0.92",
	"ruff_fix": "Sometimes",
}

_is_py(path) if endswith(path, ".py")
_is_py(path) if endswith(path, ".pyw")

# The pattern is matched against code only: string contents are emptied,
# comments dropped, and lines inside triple-quoted strings skipped.

findings contains finding if {
	some path, content in input.file_contents
	_is_py(path)
	regex.match(`(?m)def\s+\w+\s*\([^)]*=\s*(\[\]|\{\}|set\(\)|list\(\)|dict\(\))`, content)
	lines := split(content, "\n")
	masked := helpers.string_lines(lines)
	some i, line in lines
	regex.match(`def\s+\w+\s*\([^)]*=\s*(\[\]|\{\}|set\(\)|list\(\)|dict\(\))`, line)
	not i in masked
	regex.match(`def\s+\w+\s*\([^)]*=\s*(\[\]|\{\}|set\(\)|list\(\)|dict\(\))`, helpers.code(line))
	finding := {
		"rule_id": metadata.id,
		"message": "Do not use mutable data structures for argument defaults",
		"artifact_uri": path,
		"severity": metadata.severity,
		"level": metadata.level,
		"start_line": i + 1,
		"snippet": line,
	}
}

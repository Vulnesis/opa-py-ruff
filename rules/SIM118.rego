# SPDX-License-Identifier: Apache-2.0
# Ruff rule SIM118 (flake8-simplify): in dict keys
# Clean-room Rego implementation for the Vulnesis CLI input model.

package vulnetix.rules.ruff_sim118

import rego.v1

import data.vulnetix.ruff.helpers

metadata := {
	"id": "RUFF-SIM118",
	"name": "in dict keys",
	"description": "Use `key <value> dict` instead of `key <value> dict.keys()`",
	"help_uri": "https://docs.astral.sh/ruff/rules/in-dict-keys/",
	"languages": ["python"],
	"severity": "low",
	"level": "warning",
	"kind": "sast",
	"cwe": [],
	"capec": [],
	"attack_technique": [],
	"cvssv4": "",
	"cwss": "",
	"tags": ["python", "ruff", "flake8-simplify", "sim"],
	"ruff_code": "SIM118",
	"ruff_linter": "flake8-simplify",
	"ruff_name": "in-dict-keys",
	"ruff_since": "v0.0.176",
	"ruff_fix": "Always",
}

_is_py(path) if endswith(path, ".py")
_is_py(path) if endswith(path, ".pyw")

# The pattern is matched against code only: string contents are emptied,
# comments dropped, and lines inside triple-quoted strings skipped.

findings contains finding if {
	some path, content in input.file_contents
	_is_py(path)
	regex.match(`(?m)\bif\s+\w+\s+in\s+\w+\.keys\(\)`, content)
	lines := split(content, "\n")
	masked := helpers.string_lines(lines)
	some i, line in lines
	regex.match(`\bif\s+\w+\s+in\s+\w+\.keys\(\)`, line)
	not i in masked
	regex.match(`\bif\s+\w+\s+in\s+\w+\.keys\(\)`, helpers.code(line))
	finding := {
		"rule_id": metadata.id,
		"message": "Use `key in dict` instead of `key in dict.keys()`",
		"artifact_uri": path,
		"severity": metadata.severity,
		"level": metadata.level,
		"start_line": i + 1,
		"snippet": line,
	}
}

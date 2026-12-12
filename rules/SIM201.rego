# SPDX-License-Identifier: Apache-2.0
# Ruff rule SIM201 (flake8-simplify): negate equal op
# Clean-room Rego implementation for the Vulnesis CLI input model.

package vulnetix.rules.ruff_sim201

import rego.v1

import data.vulnetix.ruff.helpers

metadata := {
	"id": "RUFF-SIM201",
	"name": "negate equal op",
	"description": "Use `<value> != <value>` instead of `not <value> == <value>`",
	"help_uri": "https://docs.astral.sh/ruff/rules/negate-equal-op/",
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
	"ruff_code": "SIM201",
	"ruff_linter": "flake8-simplify",
	"ruff_name": "negate-equal-op",
	"ruff_since": "v0.0.213",
	"ruff_fix": "Always",
}

_is_py(path) if endswith(path, ".py")
_is_py(path) if endswith(path, ".pyw")

# The pattern is matched against code only: string contents are emptied,
# comments dropped, and lines inside triple-quoted strings skipped.

findings contains finding if {
	some path, content in input.file_contents
	_is_py(path)
	regex.match(`(?m)not\s+\w+\s*==\s*\w+|not\s+\w+\s*is\s+None`, content)
	lines := split(content, "\n")
	masked := helpers.string_lines(lines)
	some i, line in lines
	regex.match(`not\s+\w+\s*==\s*\w+|not\s+\w+\s*is\s+None`, line)
	not i in masked
	regex.match(`not\s+\w+\s*==\s*\w+|not\s+\w+\s*is\s+None`, helpers.code(line))
	finding := {
		"rule_id": metadata.id,
		"message": "Use != instead of not ==",
		"artifact_uri": path,
		"severity": metadata.severity,
		"level": metadata.level,
		"start_line": i + 1,
		"snippet": line,
	}
}

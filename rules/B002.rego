# SPDX-License-Identifier: Apache-2.0
# Ruff rule B002 (flake8-bugbear): unary prefix increment decrement
# Clean-room Rego implementation for the Vulnesis CLI input model.

package vulnetix.rules.ruff_b002

import rego.v1

import data.vulnetix.ruff.helpers

metadata := {
	"id": "RUFF-B002",
	"name": "unary prefix increment decrement",
	"description": "Python does not support the unary prefix increment operator (`++`)",
	"help_uri": "https://docs.astral.sh/ruff/rules/unary-prefix-increment-decrement/",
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
	"ruff_code": "B002",
	"ruff_linter": "flake8-bugbear",
	"ruff_name": "unary-prefix-increment-decrement",
	"ruff_since": "v0.0.83",
	"ruff_fix": "None",
}

_is_py(path) if endswith(path, ".py")
_is_py(path) if endswith(path, ".pyw")

# The pattern is matched against code only: string contents are emptied,
# comments dropped, and lines inside triple-quoted strings skipped.

findings contains finding if {
	some path, content in input.file_contents
	_is_py(path)
	regex.match(`(?m)(^|[=(,\[:]|\breturn)\s*(\+\+|--)\s*[A-Za-z_(]`, content)
	lines := split(content, "\n")
	masked := helpers.string_lines(lines)
	some i, line in lines
	regex.match(`(^|[=(,\[:]|\breturn)\s*(\+\+|--)\s*[A-Za-z_(]`, line)
	not i in masked
	regex.match(`(^|[=(,\[:]|\breturn)\s*(\+\+|--)\s*[A-Za-z_(]`, helpers.code(line))
	finding := {
		"rule_id": metadata.id,
		"message": "Python does not support the unary prefix increment",
		"artifact_uri": path,
		"severity": metadata.severity,
		"level": metadata.level,
		"start_line": i + 1,
		"snippet": line,
	}
}

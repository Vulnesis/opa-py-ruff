# SPDX-License-Identifier: Apache-2.0
# Ruff rule SIM211 (flake8-simplify): if expr with false true
# Clean-room Rego implementation for the Vulnesis CLI input model.

package vulnetix.rules.ruff_sim211

import rego.v1

import data.vulnetix.ruff.helpers

metadata := {
	"id": "RUFF-SIM211",
	"name": "if expr with false true",
	"description": "Use `not ...` instead of `False if ... else True`",
	"help_uri": "https://docs.astral.sh/ruff/rules/if-expr-with-false-true/",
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
	"ruff_code": "SIM211",
	"ruff_linter": "flake8-simplify",
	"ruff_name": "if-expr-with-false-true",
	"ruff_since": "v0.0.214",
	"ruff_fix": "Always",
}

_is_py(path) if endswith(path, ".py")
_is_py(path) if endswith(path, ".pyw")

# The pattern is matched against code only: string contents are emptied,
# comments dropped, and lines inside triple-quoted strings skipped.

findings contains finding if {
	some path, content in input.file_contents
	_is_py(path)
	regex.match(`(?m)False\s+if\s+.+\s+else\s+True`, content)
	lines := split(content, "\n")
	masked := helpers.string_lines(lines)
	some i, line in lines
	regex.match(`False\s+if\s+.+\s+else\s+True`, line)
	not i in masked
	regex.match(`False\s+if\s+.+\s+else\s+True`, helpers.code(line))
	finding := {
		"rule_id": metadata.id,
		"message": "Use not expression instead of False if x else True",
		"artifact_uri": path,
		"severity": metadata.severity,
		"level": metadata.level,
		"start_line": i + 1,
		"snippet": line,
	}
}

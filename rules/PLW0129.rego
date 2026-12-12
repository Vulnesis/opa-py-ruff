# SPDX-License-Identifier: Apache-2.0
# Ruff rule PLW0129 (Pylint): assert on string literal
# Clean-room Rego implementation for the Vulnesis CLI input model.

package vulnetix.rules.ruff_plw0129

import rego.v1

import data.vulnetix.ruff.helpers

metadata := {
	"id": "RUFF-PLW0129",
	"name": "assert on string literal",
	"description": "Asserting on an empty string literal will never pass",
	"help_uri": "https://docs.astral.sh/ruff/rules/assert-on-string-literal/",
	"languages": ["python"],
	"severity": "medium",
	"level": "warning",
	"kind": "sast",
	"cwe": [],
	"capec": [],
	"attack_technique": [],
	"cvssv4": "",
	"cwss": "",
	"tags": ["python", "ruff", "pylint", "plw"],
	"ruff_code": "PLW0129",
	"ruff_linter": "Pylint",
	"ruff_name": "assert-on-string-literal",
	"ruff_since": "v0.0.258",
	"ruff_fix": "None",
}

_is_py(path) if endswith(path, ".py")
_is_py(path) if endswith(path, ".pyw")

# The pattern is matched against code only: string contents are emptied,
# comments dropped, and lines inside triple-quoted strings skipped.

findings contains finding if {
	some path, content in input.file_contents
	_is_py(path)
	regex.match(`(?m)^\s*assert\s*\([^()]*,[^()]*\)\s*$`, content)
	lines := split(content, "\n")
	masked := helpers.string_lines(lines)
	some i, line in lines
	regex.match(`^\s*assert\s*\([^()]*,[^()]*\)\s*$`, line)
	not i in masked
	regex.match(`^\s*assert\s*\([^()]*,[^()]*\)\s*$`, helpers.code(line))
	finding := {
		"rule_id": metadata.id,
		"message": "Assertion of a non-empty tuple",
		"artifact_uri": path,
		"severity": metadata.severity,
		"level": metadata.level,
		"start_line": i + 1,
		"snippet": line,
	}
}

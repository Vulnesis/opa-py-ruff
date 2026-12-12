# SPDX-License-Identifier: Apache-2.0
# Ruff rule PLW3301 (Pylint): nested min max
# Clean-room Rego implementation for the Vulnesis CLI input model.

package vulnetix.rules.ruff_plw3301

import rego.v1

import data.vulnetix.ruff.helpers

metadata := {
	"id": "RUFF-PLW3301",
	"name": "nested min max",
	"description": "Nested `<value>` calls can be flattened",
	"help_uri": "https://docs.astral.sh/ruff/rules/nested-min-max/",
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
	"ruff_code": "PLW3301",
	"ruff_linter": "Pylint",
	"ruff_name": "nested-min-max",
	"ruff_since": "v0.0.266",
	"ruff_fix": "Sometimes",
}

_is_py(path) if endswith(path, ".py")
_is_py(path) if endswith(path, ".pyw")

# The pattern is matched against code only: string contents are emptied,
# comments dropped, and lines inside triple-quoted strings skipped.

findings contains finding if {
	some path, content in input.file_contents
	_is_py(path)
	regex.match(`(?m)nested\s+min\s*\(|nested\s+max\s*\(|min\s*\(.*min\s*\(|max\s*\(.*max\s*\(`, content)
	lines := split(content, "\n")
	masked := helpers.string_lines(lines)
	some i, line in lines
	regex.match(`nested\s+min\s*\(|nested\s+max\s*\(|min\s*\(.*min\s*\(|max\s*\(.*max\s*\(`, line)
	not i in masked
	regex.match(`nested\s+min\s*\(|nested\s+max\s*\(|min\s*\(.*min\s*\(|max\s*\(.*max\s*\(`, helpers.code(line))
	finding := {
		"rule_id": metadata.id,
		"message": "Nested min/max calls",
		"artifact_uri": path,
		"severity": metadata.severity,
		"level": metadata.level,
		"start_line": i + 1,
		"snippet": line,
	}
}

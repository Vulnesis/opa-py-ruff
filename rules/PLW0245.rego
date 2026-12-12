# SPDX-License-Identifier: Apache-2.0
# Ruff rule PLW0245 (Pylint): super without brackets
# Clean-room Rego implementation for the Vulnesis CLI input model.

package vulnetix.rules.ruff_plw0245

import rego.v1

import data.vulnetix.ruff.helpers

metadata := {
	"id": "RUFF-PLW0245",
	"name": "super without brackets",
	"description": "`super` call is missing parentheses",
	"help_uri": "https://docs.astral.sh/ruff/rules/super-without-brackets/",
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
	"ruff_code": "PLW0245",
	"ruff_linter": "Pylint",
	"ruff_name": "super-without-brackets",
	"ruff_since": "0.5.0",
	"ruff_fix": "Always",
}

_is_py(path) if endswith(path, ".py")
_is_py(path) if endswith(path, ".pyw")

# The pattern is matched against code only: string contents are emptied,
# comments dropped, and lines inside triple-quoted strings skipped.

findings contains finding if {
	some path, content in input.file_contents
	_is_py(path)
	regex.match(`(?m)\bsuper\.\w`, content)
	lines := split(content, "\n")
	masked := helpers.string_lines(lines)
	some i, line in lines
	regex.match(`\bsuper\.\w`, line)
	not i in masked
	regex.match(`\bsuper\.\w`, helpers.code(line))
	finding := {
		"rule_id": metadata.id,
		"message": "super() call missing __class__ cell",
		"artifact_uri": path,
		"severity": metadata.severity,
		"level": metadata.level,
		"start_line": i + 1,
		"snippet": line,
	}
}

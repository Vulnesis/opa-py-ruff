# SPDX-License-Identifier: Apache-2.0
# Ruff rule UP031 (pyupgrade): printf string formatting
# Clean-room Rego implementation for the Vulnesis CLI input model.

package vulnetix.rules.ruff_up031

import rego.v1

import data.vulnetix.ruff.helpers

metadata := {
	"id": "RUFF-UP031",
	"name": "printf string formatting",
	"description": "Use format specifiers instead of percent format",
	"help_uri": "https://docs.astral.sh/ruff/rules/printf-string-formatting/",
	"languages": ["python"],
	"severity": "low",
	"level": "warning",
	"kind": "sast",
	"cwe": [],
	"capec": [],
	"attack_technique": [],
	"cvssv4": "",
	"cwss": "",
	"tags": ["python", "ruff", "pyupgrade", "up"],
	"ruff_code": "UP031",
	"ruff_linter": "pyupgrade",
	"ruff_name": "printf-string-formatting",
	"ruff_since": "v0.0.229",
	"ruff_fix": "Sometimes",
}

_is_py(path) if endswith(path, ".py")
_is_py(path) if endswith(path, ".pyw")

# The pattern is matched against code only: string contents are emptied,
# comments dropped, and lines inside triple-quoted strings skipped.

findings contains finding if {
	some path, content in input.file_contents
	_is_py(path)
	regex.match(`(?m)["']\s*%\s*[\w(\[{]`, content)
	lines := split(content, "\n")
	masked := helpers.string_lines(lines)
	some i, line in lines
	regex.match(`["']\s*%\s*[\w(\[{]`, line)
	not i in masked
	regex.match(`(^|[^\w])[rRuU]?\"\"\s*%\s*[\w(\[{]`, helpers.code(line))
	not regex.match(`^\s*[rRbBuUfF]{0,2}["']`, line)
	finding := {
		"rule_id": metadata.id,
		"message": "Use format specifiers instead of % printf-style formatting",
		"artifact_uri": path,
		"severity": metadata.severity,
		"level": metadata.level,
		"start_line": i + 1,
		"snippet": line,
	}
}

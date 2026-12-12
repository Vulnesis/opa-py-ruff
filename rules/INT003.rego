# SPDX-License-Identifier: Apache-2.0
# Ruff rule INT003 (flake8-gettext): printf in get text func call
# Clean-room Rego implementation for the Vulnesis CLI input model.

package vulnetix.rules.ruff_int003

import rego.v1

import data.vulnetix.ruff.helpers

metadata := {
	"id": "RUFF-INT003",
	"name": "printf in get text func call",
	"description": "printf-style format in plural argument is resolved before function call",
	"help_uri": "https://docs.astral.sh/ruff/rules/printf-in-get-text-func-call/",
	"languages": ["python"],
	"severity": "low",
	"level": "warning",
	"kind": "sast",
	"cwe": [],
	"capec": [],
	"attack_technique": [],
	"cvssv4": "",
	"cwss": "",
	"tags": ["python", "ruff", "flake8-gettext", "int"],
	"ruff_code": "INT003",
	"ruff_linter": "flake8-gettext",
	"ruff_name": "printf-in-get-text-func-call",
	"ruff_since": "v0.0.260",
	"ruff_fix": "None",
}

_is_py(path) if endswith(path, ".py")
_is_py(path) if endswith(path, ".pyw")

# The pattern is matched against code only: string contents are emptied,
# comments dropped, and lines inside triple-quoted strings skipped.

findings contains finding if {
	some path, content in input.file_contents
	_is_py(path)
	regex.match(`(?m)\.format\s*\(`, content)
	lines := split(content, "\n")
	masked := helpers.string_lines(lines)
	some i, line in lines
	regex.match(`\.format\s*\(`, line)
	not i in masked
	regex.match(`(^|[^\w.])(_|gettext|ngettext)\s*\(\s*\w*\"\"\.format\s*\(`, helpers.code(line))
	finding := {
		"rule_id": metadata.id,
		"message": "Variable in gettext call",
		"artifact_uri": path,
		"severity": metadata.severity,
		"level": metadata.level,
		"start_line": i + 1,
		"snippet": line,
	}
}

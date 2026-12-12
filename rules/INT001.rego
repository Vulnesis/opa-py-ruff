# SPDX-License-Identifier: Apache-2.0
# Ruff rule INT001 (flake8-gettext): f string in get text func call
# Clean-room Rego implementation for the Vulnesis CLI input model.

package vulnetix.rules.ruff_int001

import rego.v1

import data.vulnetix.ruff.helpers

metadata := {
	"id": "RUFF-INT001",
	"name": "f string in get text func call",
	"description": "f-string in plural argument is resolved before function call",
	"help_uri": "https://docs.astral.sh/ruff/rules/f-string-in-get-text-func-call/",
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
	"ruff_code": "INT001",
	"ruff_linter": "flake8-gettext",
	"ruff_name": "f-string-in-get-text-func-call",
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
	regex.match(`(?m)\(\s*[rR]?[fF][rR]?["']`, content)
	lines := split(content, "\n")
	masked := helpers.string_lines(lines)
	some i, line in lines
	regex.match(`\(\s*[rR]?[fF][rR]?["']`, line)
	not i in masked
	regex.match(`(^|[^\w.])(_|gettext|ngettext)\s*\(\s*[rR]?[fF][rR]?\"\"`, helpers.code(line))
	finding := {
		"rule_id": metadata.id,
		"message": "f-string in gettext call",
		"artifact_uri": path,
		"severity": metadata.severity,
		"level": metadata.level,
		"start_line": i + 1,
		"snippet": line,
	}
}

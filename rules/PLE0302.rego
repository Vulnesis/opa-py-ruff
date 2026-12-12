# SPDX-License-Identifier: Apache-2.0
# Ruff rule PLE0302 (Pylint): unexpected special method signature
# Clean-room Rego implementation for the Vulnesis CLI input model.

package vulnetix.rules.ruff_ple0302

import rego.v1

import data.vulnetix.ruff.helpers

metadata := {
	"id": "RUFF-PLE0302",
	"name": "unexpected special method signature",
	"description": "The special method `{}` expects {}, {} {} given",
	"help_uri": "https://docs.astral.sh/ruff/rules/unexpected-special-method-signature/",
	"languages": ["python"],
	"severity": "high",
	"level": "error",
	"kind": "sast",
	"cwe": [],
	"capec": [],
	"attack_technique": [],
	"cvssv4": "",
	"cwss": "",
	"tags": ["python", "ruff", "pylint", "ple"],
	"ruff_code": "PLE0302",
	"ruff_linter": "Pylint",
	"ruff_name": "unexpected-special-method-signature",
	"ruff_since": "v0.0.263",
	"ruff_fix": "None",
}

_is_py(path) if endswith(path, ".py")
_is_py(path) if endswith(path, ".pyw")

# The pattern is matched against code only: string contents are emptied,
# comments dropped, and lines inside triple-quoted strings skipped.

findings contains finding if {
	some path, content in input.file_contents
	_is_py(path)
	regex.match(`(?m)^\s*def\s+__(len|bool|hash|index|str|repr|bytes|iter|next)__\s*\(\s*self\s*,\s*\w`, content)
	lines := split(content, "\n")
	masked := helpers.string_lines(lines)
	some i, line in lines
	regex.match(`^\s*def\s+__(len|bool|hash|index|str|repr|bytes|iter|next)__\s*\(\s*self\s*,\s*\w`, line)
	not i in masked
	regex.match(`^\s*def\s+__(len|bool|hash|index|str|repr|bytes|iter|next)__\s*\(\s*self\s*,\s*\w`, helpers.code(line))
	finding := {
		"rule_id": metadata.id,
		"message": "__len__ with wrong number of arguments",
		"artifact_uri": path,
		"severity": metadata.severity,
		"level": metadata.level,
		"start_line": i + 1,
		"snippet": line,
	}
}

# SPDX-License-Identifier: Apache-2.0
# Ruff rule N816 (pep8-naming): mixed case variable in global scope
# Clean-room Rego implementation for the Vulnesis CLI input model.

package vulnetix.rules.ruff_n816

import rego.v1

import data.vulnetix.ruff.helpers

metadata := {
	"id": "RUFF-N816",
	"name": "mixed case variable in global scope",
	"description": "Variable `<value>` in global scope should not be mixedCase",
	"help_uri": "https://docs.astral.sh/ruff/rules/mixed-case-variable-in-global-scope/",
	"languages": ["python"],
	"severity": "low",
	"level": "warning",
	"kind": "sast",
	"cwe": [],
	"capec": [],
	"attack_technique": [],
	"cvssv4": "",
	"cwss": "",
	"tags": ["python", "ruff", "pep8-naming", "n"],
	"ruff_code": "N816",
	"ruff_linter": "pep8-naming",
	"ruff_name": "mixed-case-variable-in-global-scope",
	"ruff_since": "v0.0.89",
	"ruff_fix": "None",
}

_is_py(path) if endswith(path, ".py")
_is_py(path) if endswith(path, ".pyw")

# The pattern is matched against code only: string contents are emptied,
# comments dropped, and lines inside triple-quoted strings skipped.

findings contains finding if {
	some path, content in input.file_contents
	_is_py(path)
	regex.match(`(?m)^[a-z][a-z0-9]*[A-Z]\w*\s*(:[^=]+)?=[^=]`, content)
	lines := split(content, "\n")
	masked := helpers.string_lines(lines)
	some i, line in lines
	regex.match(`^[a-z][a-z0-9]*[A-Z]\w*\s*(:[^=]+)?=[^=]`, line)
	not i in masked
	regex.match(`^[a-z][a-z0-9]*[A-Z]\w*\s*(:[^=]+)?=[^=]`, helpers.code(line))
	finding := {
		"rule_id": metadata.id,
		"message": "Mixedcase variable in global scope",
		"artifact_uri": path,
		"severity": metadata.severity,
		"level": metadata.level,
		"start_line": i + 1,
		"snippet": line,
	}
}

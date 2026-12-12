# SPDX-License-Identifier: Apache-2.0
# Ruff rule S302 (flake8-bandit): suspicious marshal usage
# Clean-room Rego implementation for the Vulnesis CLI input model.

package vulnetix.rules.ruff_s302

import rego.v1

import data.vulnetix.ruff.helpers

metadata := {
	"id": "RUFF-S302",
	"name": "suspicious marshal usage",
	"description": "Deserialization with the `marshal` module is possibly dangerous",
	"help_uri": "https://docs.astral.sh/ruff/rules/suspicious-marshal-usage/",
	"languages": ["python"],
	"severity": "high",
	"level": "error",
	"kind": "sast",
	"cwe": [502],
	"capec": [],
	"attack_technique": [],
	"cvssv4": "",
	"cwss": "",
	"tags": ["python", "ruff", "flake8-bandit", "s", "security"],
	"ruff_code": "S302",
	"ruff_linter": "flake8-bandit",
	"ruff_name": "suspicious-marshal-usage",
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
	regex.match(`(?m)\bmarshal\.loads?\s*\(`, content)
	lines := split(content, "\n")
	masked := helpers.string_lines(lines)
	some i, line in lines
	regex.match(`\bmarshal\.loads?\s*\(`, line)
	not i in masked
	regex.match(`\bmarshal\.loads?\s*\(`, helpers.code(line))
	finding := {
		"rule_id": metadata.id,
		"message": "Marshal deserialisation is not secure",
		"artifact_uri": path,
		"severity": metadata.severity,
		"level": metadata.level,
		"start_line": i + 1,
		"snippet": line,
	}
}

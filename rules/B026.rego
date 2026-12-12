# SPDX-License-Identifier: Apache-2.0
# Ruff rule B026 (flake8-bugbear): star arg unpacking after keyword arg
# Clean-room Rego implementation for the Vulnesis CLI input model.

package vulnetix.rules.ruff_b026

import rego.v1

import data.vulnetix.ruff.helpers

metadata := {
	"id": "RUFF-B026",
	"name": "star arg unpacking after keyword arg",
	"description": "Star-arg unpacking after a keyword argument is strongly discouraged",
	"help_uri": "https://docs.astral.sh/ruff/rules/star-arg-unpacking-after-keyword-arg/",
	"languages": ["python"],
	"severity": "medium",
	"level": "warning",
	"kind": "sast",
	"cwe": [],
	"capec": [],
	"attack_technique": [],
	"cvssv4": "",
	"cwss": "",
	"tags": ["python", "ruff", "flake8-bugbear", "b"],
	"ruff_code": "B026",
	"ruff_linter": "flake8-bugbear",
	"ruff_name": "star-arg-unpacking-after-keyword-arg",
	"ruff_since": "v0.0.109",
	"ruff_fix": "None",
}

_is_py(path) if endswith(path, ".py")
_is_py(path) if endswith(path, ".pyw")

# The pattern is matched against code only: string contents are emptied,
# comments dropped, and lines inside triple-quoted strings skipped.

findings contains finding if {
	some path, content in input.file_contents
	_is_py(path)
	regex.match(`(?m)\w\s*\([^()]*\b\w+\s*=[^=][^()]*,\s*\*[A-Za-z_(]`, content)
	lines := split(content, "\n")
	masked := helpers.string_lines(lines)
	some i, line in lines
	regex.match(`\w\s*\([^()]*\b\w+\s*=[^=][^()]*,\s*\*[A-Za-z_(]`, line)
	not i in masked
	regex.match(`\w\s*\([^()]*\b\w+\s*=[^=][^()]*,\s*\*[A-Za-z_(]`, helpers.code(line))
	not regex.match(`^\s*(async\s+)?def\s`, line)
	not regex.match(`\blambda\b`, line)
	finding := {
		"rule_id": metadata.id,
		"message": "Star argument must come after keyword arguments",
		"artifact_uri": path,
		"severity": metadata.severity,
		"level": metadata.level,
		"start_line": i + 1,
		"snippet": line,
	}
}

# SPDX-License-Identifier: Apache-2.0
# Ruff rule B035 (flake8-bugbear): static key dict comprehension
# Clean-room Rego implementation for the Vulnesis CLI input model.

package vulnetix.rules.ruff_b035

import rego.v1

import data.vulnetix.ruff.helpers

metadata := {
	"id": "RUFF-B035",
	"name": "static key dict comprehension",
	"description": "Dictionary comprehension uses static key: `<value>`",
	"help_uri": "https://docs.astral.sh/ruff/rules/static-key-dict-comprehension/",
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
	"ruff_code": "B035",
	"ruff_linter": "flake8-bugbear",
	"ruff_name": "static-key-dict-comprehension",
	"ruff_since": "v0.2.0",
	"ruff_fix": "None",
}

_is_py(path) if endswith(path, ".py")
_is_py(path) if endswith(path, ".pyw")

# The pattern is matched against code only: string contents are emptied,
# comments dropped, and lines inside triple-quoted strings skipped.

findings contains finding if {
	some path, content in input.file_contents
	_is_py(path)
	regex.match(`(?m)\{\s*([bBuU]?["']|-?\d|None|True|False)[^{}]*\bfor\s`, content)
	lines := split(content, "\n")
	masked := helpers.string_lines(lines)
	some i, line in lines
	regex.match(`\{\s*([bBuU]?["']|-?\d|None|True|False)[^{}]*\bfor\s`, line)
	not i in masked
	regex.match(`\{\s*([bBuU]?\"\"|-?\d+|None|True|False)\s*:[^{}]*\bfor\s`, helpers.code(line))
	finding := {
		"rule_id": metadata.id,
		"message": "Static key in dict comprehension",
		"artifact_uri": path,
		"severity": metadata.severity,
		"level": metadata.level,
		"start_line": i + 1,
		"snippet": line,
	}
}

# SPDX-License-Identifier: Apache-2.0
# Ruff rule FURB163 (refurb): redundant log base
# Clean-room Rego implementation for the Vulnesis CLI input model.

package vulnetix.rules.ruff_furb163

import rego.v1

import data.vulnetix.ruff.helpers

metadata := {
	"id": "RUFF-FURB163",
	"name": "redundant log base",
	"description": "Prefer `math.<value>(<value>)` over `math.log` with a redundant base",
	"help_uri": "https://docs.astral.sh/ruff/rules/redundant-log-base/",
	"languages": ["python"],
	"severity": "low",
	"level": "warning",
	"kind": "sast",
	"cwe": [],
	"capec": [],
	"attack_technique": [],
	"cvssv4": "",
	"cwss": "",
	"tags": ["python", "ruff", "refurb", "furb"],
	"ruff_code": "FURB163",
	"ruff_linter": "refurb",
	"ruff_name": "redundant-log-base",
	"ruff_since": "0.5.0",
	"ruff_fix": "Sometimes",
}

_is_py(path) if endswith(path, ".py")
_is_py(path) if endswith(path, ".pyw")

# The pattern is matched against code only: string contents are emptied,
# comments dropped, and lines inside triple-quoted strings skipped.

findings contains finding if {
	some path, content in input.file_contents
	_is_py(path)
	regex.match(`(?m)\bmath\.log\s*\(\s*[^,()]+,\s*(2|10|math\.e)\s*\)`, content)
	lines := split(content, "\n")
	masked := helpers.string_lines(lines)
	some i, line in lines
	regex.match(`\bmath\.log\s*\(\s*[^,()]+,\s*(2|10|math\.e)\s*\)`, line)
	not i in masked
	regex.match(`\bmath\.log\s*\(\s*[^,()]+,\s*(2|10|math\.e)\s*\)`, helpers.code(line))
	finding := {
		"rule_id": metadata.id,
		"message": "Use math.log2/log10 instead of math.log with base",
		"artifact_uri": path,
		"severity": metadata.severity,
		"level": metadata.level,
		"start_line": i + 1,
		"snippet": line,
	}
}

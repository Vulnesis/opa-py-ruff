# SPDX-License-Identifier: Apache-2.0
# Ruff rule FURB171 (refurb): single item membership test
# Clean-room Rego implementation for the Vulnesis CLI input model.

package vulnetix.rules.ruff_furb171

import rego.v1

import data.vulnetix.ruff.helpers

metadata := {
	"id": "RUFF-FURB171",
	"name": "single item membership test",
	"description": "Membership test against single-item container",
	"help_uri": "https://docs.astral.sh/ruff/rules/single-item-membership-test/",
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
	"ruff_code": "FURB171",
	"ruff_linter": "refurb",
	"ruff_name": "single-item-membership-test",
	"ruff_since": "0.15.0",
	"ruff_fix": "Sometimes",
}

_is_py(path) if endswith(path, ".py")
_is_py(path) if endswith(path, ".pyw")

# The pattern is matched against code only: string contents are emptied,
# comments dropped, and lines inside triple-quoted strings skipped.

findings contains finding if {
	some path, content in input.file_contents
	_is_py(path)
	regex.match(`(?m)[\w)\]\"]\s+(not\s+)?in\s+[\[(]\s*[\w.]+\s*,?\s*[\])]`, content)
	lines := split(content, "\n")
	masked := helpers.string_lines(lines)
	some i, line in lines
	regex.match(`[\w)\]\"]\s+(not\s+)?in\s+[\[(]\s*[\w.]+\s*,?\s*[\])]`, line)
	not i in masked
	regex.match(`[\w)\]\"]\s+(not\s+)?in\s+[\[(]\s*[\w.]+\s*,?\s*[\])]`, helpers.code(line))
	not regex.match(`\bfor\s+[^:]*\bin\s+[\[(]`, line)
	finding := {
		"rule_id": metadata.id,
		"message": "Use in (x,) instead of in [x]",
		"artifact_uri": path,
		"severity": metadata.severity,
		"level": metadata.level,
		"start_line": i + 1,
		"snippet": line,
	}
}

# SPDX-License-Identifier: Apache-2.0
# Ruff rule UP020 (pyupgrade): open alias
# Clean-room Rego implementation for the Vulnesis CLI input model.

package vulnetix.rules.ruff_up020

import rego.v1

import data.vulnetix.ruff.helpers

metadata := {
	"id": "RUFF-UP020",
	"name": "open alias",
	"description": "Use builtin `open`",
	"help_uri": "https://docs.astral.sh/ruff/rules/open-alias/",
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
	"ruff_code": "UP020",
	"ruff_linter": "pyupgrade",
	"ruff_name": "open-alias",
	"ruff_since": "v0.0.196",
	"ruff_fix": "Sometimes",
}

_is_py(path) if endswith(path, ".py")
_is_py(path) if endswith(path, ".pyw")

# The pattern is matched against code only: string contents are emptied,
# comments dropped, and lines inside triple-quoted strings skipped.

findings contains finding if {
	some path, content in input.file_contents
	_is_py(path)
	regex.match(`(?m)\bio\.open\b`, content)
	lines := split(content, "\n")
	masked := helpers.string_lines(lines)
	some i, line in lines
	regex.match(`\bio\.open\b`, line)
	not i in masked
	regex.match(`\bio\.open\b`, helpers.code(line))
	finding := {
		"rule_id": metadata.id,
		"message": "Use builtin open() instead of io.open()",
		"artifact_uri": path,
		"severity": metadata.severity,
		"level": metadata.level,
		"start_line": i + 1,
		"snippet": line,
	}
}

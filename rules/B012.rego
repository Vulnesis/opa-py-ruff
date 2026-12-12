# SPDX-License-Identifier: Apache-2.0
# Ruff rule B012 (flake8-bugbear): jump statement in finally
# Clean-room Rego implementation for the Vulnesis CLI input model.

package vulnetix.rules.ruff_b012

import rego.v1

import data.vulnetix.ruff.helpers

metadata := {
	"id": "RUFF-B012",
	"name": "jump statement in finally",
	"description": "`<value>` inside `finally` blocks cause exceptions to be silenced",
	"help_uri": "https://docs.astral.sh/ruff/rules/jump-statement-in-finally/",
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
	"ruff_code": "B012",
	"ruff_linter": "flake8-bugbear",
	"ruff_name": "jump-statement-in-finally",
	"ruff_since": "v0.0.116",
	"ruff_fix": "None",
}

_is_py(path) if endswith(path, ".py")
_is_py(path) if endswith(path, ".pyw")

# The pattern is matched against code only: string contents are emptied,
# comments dropped, and lines inside triple-quoted strings skipped.

findings contains finding if {
	some path, content in input.file_contents
	_is_py(path)
	regex.match(`(?m)\breturn\b.*\bfinally\b|\bfinally\b.*\breturn\b`, content)
	lines := split(content, "\n")
	masked := helpers.string_lines(lines)
	some i, line in lines
	regex.match(`\breturn\b.*\bfinally\b|\bfinally\b.*\breturn\b`, line)
	not i in masked
	regex.match(`\breturn\b.*\bfinally\b|\bfinally\b.*\breturn\b`, helpers.code(line))
	finding := {
		"rule_id": metadata.id,
		"message": "return inside finally block",
		"artifact_uri": path,
		"severity": metadata.severity,
		"level": metadata.level,
		"start_line": i + 1,
		"snippet": line,
	}
}

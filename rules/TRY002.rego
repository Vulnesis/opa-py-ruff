# SPDX-License-Identifier: Apache-2.0
# Ruff rule TRY002 (tryceratops): raise vanilla class
# Clean-room Rego implementation for the Vulnesis CLI input model.

package vulnetix.rules.ruff_try002

import rego.v1

import data.vulnetix.ruff.helpers

metadata := {
	"id": "RUFF-TRY002",
	"name": "raise vanilla class",
	"description": "Create your own exception",
	"help_uri": "https://docs.astral.sh/ruff/rules/raise-vanilla-class/",
	"languages": ["python"],
	"severity": "low",
	"level": "warning",
	"kind": "sast",
	"cwe": [],
	"capec": [],
	"attack_technique": [],
	"cvssv4": "",
	"cwss": "",
	"tags": ["python", "ruff", "tryceratops", "try"],
	"ruff_code": "TRY002",
	"ruff_linter": "tryceratops",
	"ruff_name": "raise-vanilla-class",
	"ruff_since": "v0.0.236",
	"ruff_fix": "None",
}

_is_py(path) if endswith(path, ".py")
_is_py(path) if endswith(path, ".pyw")

# The pattern is matched against code only: string contents are emptied,
# comments dropped, and lines inside triple-quoted strings skipped.

findings contains finding if {
	some path, content in input.file_contents
	_is_py(path)
	regex.match(`(?m)^\s*raise\s+(Exception|BaseException)\s*(\(|$)`, content)
	lines := split(content, "\n")
	masked := helpers.string_lines(lines)
	some i, line in lines
	regex.match(`^\s*raise\s+(Exception|BaseException)\s*(\(|$)`, line)
	not i in masked
	regex.match(`^\s*raise\s+(Exception|BaseException)\s*(\(|$)`, helpers.code(line))
	finding := {
		"rule_id": metadata.id,
		"message": "Create your own exception",
		"artifact_uri": path,
		"severity": metadata.severity,
		"level": metadata.level,
		"start_line": i + 1,
		"snippet": line,
	}
}

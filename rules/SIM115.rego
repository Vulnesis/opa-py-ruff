# SPDX-License-Identifier: Apache-2.0
# Ruff rule SIM115 (flake8-simplify): open file with context handler
# Clean-room Rego implementation for the Vulnesis CLI input model.

package vulnetix.rules.ruff_sim115

import rego.v1

import data.vulnetix.ruff.helpers

metadata := {
	"id": "RUFF-SIM115",
	"name": "open file with context handler",
	"description": "Use a context manager for opening files",
	"help_uri": "https://docs.astral.sh/ruff/rules/open-file-with-context-handler/",
	"languages": ["python"],
	"severity": "low",
	"level": "warning",
	"kind": "sast",
	"cwe": [],
	"capec": [],
	"attack_technique": [],
	"cvssv4": "",
	"cwss": "",
	"tags": ["python", "ruff", "flake8-simplify", "sim"],
	"ruff_code": "SIM115",
	"ruff_linter": "flake8-simplify",
	"ruff_name": "open-file-with-context-handler",
	"ruff_since": "v0.0.219",
	"ruff_fix": "None",
}

_is_py(path) if endswith(path, ".py")
_is_py(path) if endswith(path, ".pyw")

# The pattern is matched against code only: string contents are emptied,
# comments dropped, and lines inside triple-quoted strings skipped.

findings contains finding if {
	some path, content in input.file_contents
	_is_py(path)
	regex.match(`(?m)(^|[^\w.])open\s*\(`, content)
	lines := split(content, "\n")
	masked := helpers.string_lines(lines)
	some i, line in lines
	regex.match(`(^|[^\w.])open\s*\(`, line)
	not i in masked
	regex.match(`(^|[^\w.])open\s*\(`, helpers.code(line))
	not regex.match(`^\s*(async\s+)?def\s`, line)
	not regex.match(`\bwith\b`, line)
	not regex.match(`^\s*return\b`, line)
	not regex.match(`enter_context|closing\s*\(`, line)
	finding := {
		"rule_id": metadata.id,
		"message": "Use context handler for opening files",
		"artifact_uri": path,
		"severity": metadata.severity,
		"level": metadata.level,
		"start_line": i + 1,
		"snippet": line,
	}
}

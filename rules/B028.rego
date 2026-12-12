# SPDX-License-Identifier: Apache-2.0
# Ruff rule B028 (flake8-bugbear): no explicit stacklevel
# Clean-room Rego implementation for the Vulnesis CLI input model.

package vulnetix.rules.ruff_b028

import rego.v1

import data.vulnetix.ruff.helpers

metadata := {
	"id": "RUFF-B028",
	"name": "no explicit stacklevel",
	"description": "No explicit `stacklevel` keyword argument found",
	"help_uri": "https://docs.astral.sh/ruff/rules/no-explicit-stacklevel/",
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
	"ruff_code": "B028",
	"ruff_linter": "flake8-bugbear",
	"ruff_name": "no-explicit-stacklevel",
	"ruff_since": "v0.0.257",
	"ruff_fix": "Always",
}

_is_py(path) if endswith(path, ".py")
_is_py(path) if endswith(path, ".pyw")

# The pattern is matched against code only: string contents are emptied,
# comments dropped, and lines inside triple-quoted strings skipped.

findings contains finding if {
	some path, content in input.file_contents
	_is_py(path)
	regex.match(`(?m)\bwarnings\.warn\s*\(([^()]|\([^()]*\))*\)`, content)
	lines := split(content, "\n")
	masked := helpers.string_lines(lines)
	some i, line in lines
	regex.match(`\bwarnings\.warn\s*\(([^()]|\([^()]*\))*\)`, line)
	not i in masked
	regex.match(`\bwarnings\.warn\s*\(([^()]|\([^()]*\))*\)`, helpers.code(line))
	not regex.match(`stacklevel`, line)
	finding := {
		"rule_id": metadata.id,
		"message": "warnings.warn() without stacklevel",
		"artifact_uri": path,
		"severity": metadata.severity,
		"level": metadata.level,
		"start_line": i + 1,
		"snippet": line,
	}
}

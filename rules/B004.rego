# SPDX-License-Identifier: Apache-2.0
# Ruff rule B004 (flake8-bugbear): unreliable callable check
# Clean-room Rego implementation for the Vulnesis CLI input model.

package vulnetix.rules.ruff_b004

import rego.v1

import data.vulnetix.ruff.helpers

metadata := {
	"id": "RUFF-B004",
	"name": "unreliable callable check",
	"description": "Using `hasattr(x, '__call__')` to test if x is callable is unreliable. Use `callable(x)` for consistent results.",
	"help_uri": "https://docs.astral.sh/ruff/rules/unreliable-callable-check/",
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
	"ruff_code": "B004",
	"ruff_linter": "flake8-bugbear",
	"ruff_name": "unreliable-callable-check",
	"ruff_since": "v0.0.106",
	"ruff_fix": "Sometimes",
}

_is_py(path) if endswith(path, ".py")
_is_py(path) if endswith(path, ".pyw")

# Comment lines and lines inside triple-quoted strings are skipped.

findings contains finding if {
	some path, content in input.file_contents
	_is_py(path)
	regex.match(`(?m)\bhasattr\s*\([^,()]+,\s*["']__call__["']\s*\)`, content)
	lines := split(content, "\n")
	masked := helpers.string_lines(lines)
	some i, line in lines
	regex.match(`\bhasattr\s*\([^,()]+,\s*["']__call__["']\s*\)`, line)
	not i in masked
	helpers.not_comment(line)
	finding := {
		"rule_id": metadata.id,
		"message": "Do not augment __all__ with +=",
		"artifact_uri": path,
		"severity": metadata.severity,
		"level": metadata.level,
		"start_line": i + 1,
		"snippet": line,
	}
}

# SPDX-License-Identifier: Apache-2.0
# Ruff rule NPY003 (NumPy-specific rules): numpy deprecated function
# Clean-room Rego implementation for the Vulnesis CLI input model.

package vulnetix.rules.ruff_npy003

import rego.v1

import data.vulnetix.ruff.helpers

metadata := {
	"id": "RUFF-NPY003",
	"name": "numpy deprecated function",
	"description": "`np.<value>` is deprecated; use `np.<value>` instead",
	"help_uri": "https://docs.astral.sh/ruff/rules/numpy-deprecated-function/",
	"languages": ["python"],
	"severity": "low",
	"level": "warning",
	"kind": "sast",
	"cwe": [],
	"capec": [],
	"attack_technique": [],
	"cvssv4": "",
	"cwss": "",
	"tags": ["python", "ruff", "numpy-specific-rules", "npy"],
	"ruff_code": "NPY003",
	"ruff_linter": "NumPy-specific rules",
	"ruff_name": "numpy-deprecated-function",
	"ruff_since": "v0.0.276",
	"ruff_fix": "Sometimes",
}

_is_py(path) if endswith(path, ".py")
_is_py(path) if endswith(path, ".pyw")

# The pattern is matched against code only: string contents are emptied,
# comments dropped, and lines inside triple-quoted strings skipped.

findings contains finding if {
	some path, content in input.file_contents
	_is_py(path)
	regex.match(`(?m)\bnp\.(round_|product|cumproduct|sometrue|alltrue)\s*\(`, content)
	lines := split(content, "\n")
	masked := helpers.string_lines(lines)
	some i, line in lines
	regex.match(`\bnp\.(round_|product|cumproduct|sometrue|alltrue)\s*\(`, line)
	not i in masked
	regex.match(`\bnp\.(round_|product|cumproduct|sometrue|alltrue)\s*\(`, helpers.code(line))
	finding := {
		"rule_id": metadata.id,
		"message": "VisibleDeprecationWarning usage",
		"artifact_uri": path,
		"severity": metadata.severity,
		"level": metadata.level,
		"start_line": i + 1,
		"snippet": line,
	}
}

# SPDX-License-Identifier: Apache-2.0
# Ruff rule FURB105 (refurb): print empty string
# Clean-room Rego implementation for the Vulnesis CLI input model.

package vulnetix.rules.ruff_furb105

import rego.v1

import data.vulnetix.ruff.helpers

metadata := {
	"id": "RUFF-FURB105",
	"name": "print empty string",
	"description": "Unnecessary empty string passed to `print`",
	"help_uri": "https://docs.astral.sh/ruff/rules/print-empty-string/",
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
	"ruff_code": "FURB105",
	"ruff_linter": "refurb",
	"ruff_name": "print-empty-string",
	"ruff_since": "0.5.0",
	"ruff_fix": "Sometimes",
}

_is_py(path) if endswith(path, ".py")
_is_py(path) if endswith(path, ".pyw")

# Comment lines and lines inside triple-quoted strings are skipped.

findings contains finding if {
	some path, content in input.file_contents
	_is_py(path)
	regex.match(`(?m)(^|[^\w.])print\s*\(\s*(""|'')\s*\)`, content)
	lines := split(content, "\n")
	masked := helpers.string_lines(lines)
	some i, line in lines
	regex.match(`(^|[^\w.])print\s*\(\s*(""|'')\s*\)`, line)
	not i in masked
	helpers.not_comment(line)
	finding := {
		"rule_id": metadata.id,
		"message": "Unnecessary list in str.join()",
		"artifact_uri": path,
		"severity": metadata.severity,
		"level": metadata.level,
		"start_line": i + 1,
		"snippet": line,
	}
}

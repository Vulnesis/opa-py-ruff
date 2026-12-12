# SPDX-License-Identifier: Apache-2.0
# Ruff rule FURB161 (refurb): bit count
# Clean-room Rego implementation for the Vulnesis CLI input model.

package vulnetix.rules.ruff_furb161

import rego.v1

import data.vulnetix.ruff.helpers

metadata := {
	"id": "RUFF-FURB161",
	"name": "bit count",
	"description": "Use of `bin(<value>).count('1')`",
	"help_uri": "https://docs.astral.sh/ruff/rules/bit-count/",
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
	"ruff_code": "FURB161",
	"ruff_linter": "refurb",
	"ruff_name": "bit-count",
	"ruff_since": "0.5.0",
	"ruff_fix": "Always",
}

_is_py(path) if endswith(path, ".py")
_is_py(path) if endswith(path, ".pyw")

# Comment lines and lines inside triple-quoted strings are skipped.

findings contains finding if {
	some path, content in input.file_contents
	_is_py(path)
	regex.match(`(?m)\bbin\s*\([^()]*\)\.count\s*\(\s*["']1["']\s*\)`, content)
	lines := split(content, "\n")
	masked := helpers.string_lines(lines)
	some i, line in lines
	regex.match(`\bbin\s*\([^()]*\)\.count\s*\(\s*["']1["']\s*\)`, line)
	not i in masked
	helpers.not_comment(line)
	finding := {
		"rule_id": metadata.id,
		"message": "Use bin(x).count(\"1\") instead",
		"artifact_uri": path,
		"severity": metadata.severity,
		"level": metadata.level,
		"start_line": i + 1,
		"snippet": line,
	}
}

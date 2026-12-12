# SPDX-License-Identifier: Apache-2.0
# Ruff rule PD101 (pandas-vet): pandas nunique constant series check
# Clean-room Rego implementation for the Vulnesis CLI input model.

package vulnetix.rules.ruff_pd101

import rego.v1

import data.vulnetix.ruff.helpers

metadata := {
	"id": "RUFF-PD101",
	"name": "pandas nunique constant series check",
	"description": "Using `series.nunique()` for checking that a series is constant is inefficient",
	"help_uri": "https://docs.astral.sh/ruff/rules/pandas-nunique-constant-series-check/",
	"languages": ["python"],
	"severity": "low",
	"level": "warning",
	"kind": "sast",
	"cwe": [],
	"capec": [],
	"attack_technique": [],
	"cvssv4": "",
	"cwss": "",
	"tags": ["python", "ruff", "pandas-vet", "pd"],
	"ruff_code": "PD101",
	"ruff_linter": "pandas-vet",
	"ruff_name": "pandas-nunique-constant-series-check",
	"ruff_since": "v0.0.279",
	"ruff_fix": "None",
}

_is_py(path) if endswith(path, ".py")
_is_py(path) if endswith(path, ".pyw")

# The pattern is matched against code only: string contents are emptied,
# comments dropped, and lines inside triple-quoted strings skipped.

findings contains finding if {
	some path, content in input.file_contents
	_is_py(path)
	regex.match(`(?m)^\s*(import|from)\s+pandas\b`, content)
	regex.match(`(?m)\.nunique\s*\(\s*\)\s*(==|!=)\s*1\b`, content)
	lines := split(content, "\n")
	masked := helpers.string_lines(lines)
	some i, line in lines
	regex.match(`\.nunique\s*\(\s*\)\s*(==|!=)\s*1\b`, line)
	not i in masked
	regex.match(`\.nunique\s*\(\s*\)\s*(==|!=)\s*1\b`, helpers.code(line))
	finding := {
		"rule_id": metadata.id,
		"message": "Use series.unique().size instead of series.nunique()",
		"artifact_uri": path,
		"severity": metadata.severity,
		"level": metadata.level,
		"start_line": i + 1,
		"snippet": line,
	}
}

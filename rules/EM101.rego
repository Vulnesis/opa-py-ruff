# SPDX-License-Identifier: Apache-2.0
# Ruff rule EM101 (flake8-errmsg): raw string in exception
# Clean-room Rego implementation for the Vulnesis CLI input model.

package vulnetix.rules.ruff_em101

import rego.v1

import data.vulnetix.ruff.helpers

metadata := {
	"id": "RUFF-EM101",
	"name": "raw string in exception",
	"description": "Exception must not use a string literal, assign to variable first",
	"help_uri": "https://docs.astral.sh/ruff/rules/raw-string-in-exception/",
	"languages": ["python"],
	"severity": "low",
	"level": "warning",
	"kind": "sast",
	"cwe": [],
	"capec": [],
	"attack_technique": [],
	"cvssv4": "",
	"cwss": "",
	"tags": ["python", "ruff", "flake8-errmsg", "em"],
	"ruff_code": "EM101",
	"ruff_linter": "flake8-errmsg",
	"ruff_name": "raw-string-in-exception",
	"ruff_since": "v0.0.183",
	"ruff_fix": "Sometimes",
}

_is_py(path) if endswith(path, ".py")
_is_py(path) if endswith(path, ".pyw")

# The pattern is matched against code only: string contents are emptied,
# comments dropped, and lines inside triple-quoted strings skipped.

findings contains finding if {
	some path, content in input.file_contents
	_is_py(path)
	regex.match(`(?m)\braise\s+[\w.]+\s*\(\s*[rRuU]?[\"']`, content)
	lines := split(content, "\n")
	masked := helpers.string_lines(lines)
	some i, line in lines
	regex.match(`\braise\s+[\w.]+\s*\(\s*[rRuU]?[\"']`, line)
	not i in masked
	regex.match(`\braise\s+[\w.]+\s*\(\s*[rRuU]?\"\"\s*[,)]`, helpers.code(line))
	finding := {
		"rule_id": metadata.id,
		"message": "String literal as exception argument",
		"artifact_uri": path,
		"severity": metadata.severity,
		"level": metadata.level,
		"start_line": i + 1,
		"snippet": line,
	}
}

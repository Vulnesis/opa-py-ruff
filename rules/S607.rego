# SPDX-License-Identifier: Apache-2.0
# Ruff rule S607 (flake8-bandit): start process with partial path
# Clean-room Rego implementation for the Vulnesis CLI input model.

package vulnetix.rules.ruff_s607

import rego.v1

import data.vulnetix.ruff.helpers

metadata := {
	"id": "RUFF-S607",
	"name": "start process with partial path",
	"description": "Starting a process with a partial executable path",
	"help_uri": "https://docs.astral.sh/ruff/rules/start-process-with-partial-path/",
	"languages": ["python"],
	"severity": "high",
	"level": "error",
	"kind": "sast",
	"cwe": [78],
	"capec": [],
	"attack_technique": [],
	"cvssv4": "",
	"cwss": "",
	"tags": ["python", "ruff", "flake8-bandit", "s"],
	"ruff_code": "S607",
	"ruff_linter": "flake8-bandit",
	"ruff_name": "start-process-with-partial-path",
	"ruff_since": "v0.0.262",
	"ruff_fix": "None",
}

_is_py(path) if endswith(path, ".py")
_is_py(path) if endswith(path, ".pyw")

# Comment lines and lines inside triple-quoted strings are skipped.

findings contains finding if {
	some path, content in input.file_contents
	_is_py(path)
	regex.match(`(?m)\bsubprocess\.\w+\s*\(\s*\[?\s*["'][^/"'\\.~][^"']*["']`, content)
	lines := split(content, "\n")
	masked := helpers.string_lines(lines)
	some i, line in lines
	regex.match(`\bsubprocess\.\w+\s*\(\s*\[?\s*["'][^/"'\\.~][^"']*["']`, line)
	not i in masked
	helpers.not_comment(line)
	finding := {
		"rule_id": metadata.id,
		"message": "Starting a process with a partial executable path",
		"artifact_uri": path,
		"severity": metadata.severity,
		"level": metadata.level,
		"start_line": i + 1,
		"snippet": line,
	}
}

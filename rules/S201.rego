# SPDX-License-Identifier: Apache-2.0
# Ruff rule S201 (flake8-bandit): flask debug true
# Clean-room Rego implementation for the Vulnesis CLI input model.

package vulnetix.rules.ruff_s201

import rego.v1

import data.vulnetix.ruff.helpers

metadata := {
	"id": "RUFF-S201",
	"name": "flask debug true",
	"description": "Use of `debug=True` in Flask app detected",
	"help_uri": "https://docs.astral.sh/ruff/rules/flask-debug-true/",
	"languages": ["python"],
	"severity": "high",
	"level": "error",
	"kind": "sast",
	"cwe": [],
	"capec": [],
	"attack_technique": [],
	"cvssv4": "",
	"cwss": "",
	"tags": ["python", "ruff", "flake8-bandit", "s"],
	"ruff_code": "S201",
	"ruff_linter": "flake8-bandit",
	"ruff_name": "flask-debug-true",
	"ruff_since": "v0.2.0",
	"ruff_fix": "None",
}

_is_py(path) if endswith(path, ".py")
_is_py(path) if endswith(path, ".pyw")

# The pattern is matched against code only: string contents are emptied,
# comments dropped, and lines inside triple-quoted strings skipped.

findings contains finding if {
	some path, content in input.file_contents
	_is_py(path)
	regex.match(`(?m)^\s*(from\s+flask\b|import\s+flask\b)`, content)
	regex.match(`(?m)\bapp\.run\s*\(.*\bdebug\s*=\s*True\b`, content)
	lines := split(content, "\n")
	masked := helpers.string_lines(lines)
	some i, line in lines
	regex.match(`\bapp\.run\s*\(.*\bdebug\s*=\s*True\b`, line)
	not i in masked
	regex.match(`\bapp\.run\s*\(.*\bdebug\s*=\s*True\b`, helpers.code(line))
	finding := {
		"rule_id": metadata.id,
		"message": "Flask app run with debug enabled",
		"artifact_uri": path,
		"severity": metadata.severity,
		"level": metadata.level,
		"start_line": i + 1,
		"snippet": line,
	}
}

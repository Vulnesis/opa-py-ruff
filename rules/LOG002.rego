# SPDX-License-Identifier: Apache-2.0
# Ruff rule LOG002 (flake8-logging): invalid get logger argument
# Clean-room Rego implementation for the Vulnesis CLI input model.

package vulnetix.rules.ruff_log002

import rego.v1

import data.vulnetix.ruff.helpers

metadata := {
	"id": "RUFF-LOG002",
	"name": "invalid get logger argument",
	"description": "Use `__name__` with `logging.getLogger()`",
	"help_uri": "https://docs.astral.sh/ruff/rules/invalid-get-logger-argument/",
	"languages": ["python"],
	"severity": "low",
	"level": "warning",
	"kind": "sast",
	"cwe": [],
	"capec": [],
	"attack_technique": [],
	"cvssv4": "",
	"cwss": "",
	"tags": ["python", "ruff", "flake8-logging", "log"],
	"ruff_code": "LOG002",
	"ruff_linter": "flake8-logging",
	"ruff_name": "invalid-get-logger-argument",
	"ruff_since": "v0.2.0",
	"ruff_fix": "Sometimes",
}

_is_py(path) if endswith(path, ".py")
_is_py(path) if endswith(path, ".pyw")

# The pattern is matched against code only: string contents are emptied,
# comments dropped, and lines inside triple-quoted strings skipped.

findings contains finding if {
	some path, content in input.file_contents
	_is_py(path)
	regex.match(`(?m)\bgetLogger\s*\(\s*__(file|cached)__\s*\)`, content)
	lines := split(content, "\n")
	masked := helpers.string_lines(lines)
	some i, line in lines
	regex.match(`\bgetLogger\s*\(\s*__(file|cached)__\s*\)`, line)
	not i in masked
	regex.match(`\bgetLogger\s*\(\s*__(file|cached)__\s*\)`, helpers.code(line))
	finding := {
		"rule_id": metadata.id,
		"message": "Use of exc_info=True with logger",
		"artifact_uri": path,
		"severity": metadata.severity,
		"level": metadata.level,
		"start_line": i + 1,
		"snippet": line,
	}
}

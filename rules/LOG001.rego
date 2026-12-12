# SPDX-License-Identifier: Apache-2.0
# Ruff rule LOG001 (flake8-logging): direct logger instantiation
# Clean-room Rego implementation for the Vulnesis CLI input model.

package vulnetix.rules.ruff_log001

import rego.v1

import data.vulnetix.ruff.helpers

metadata := {
	"id": "RUFF-LOG001",
	"name": "direct logger instantiation",
	"description": "Use `logging.getLogger()` to instantiate loggers",
	"help_uri": "https://docs.astral.sh/ruff/rules/direct-logger-instantiation/",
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
	"ruff_code": "LOG001",
	"ruff_linter": "flake8-logging",
	"ruff_name": "direct-logger-instantiation",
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
	regex.match(`(?m)\blogging\.Logger\s*\(`, content)
	lines := split(content, "\n")
	masked := helpers.string_lines(lines)
	some i, line in lines
	regex.match(`\blogging\.Logger\s*\(`, line)
	not i in masked
	regex.match(`\blogging\.Logger\s*\(`, helpers.code(line))
	finding := {
		"rule_id": metadata.id,
		"message": "Use of logging.getLogger(__name__)",
		"artifact_uri": path,
		"severity": metadata.severity,
		"level": metadata.level,
		"start_line": i + 1,
		"snippet": line,
	}
}
